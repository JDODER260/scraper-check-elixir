defmodule ScraperCheck.Checker do
  @moduledoc false
  # Who gets the "Are you human?" page, and why. `check` is what ScraperCheck keeps; a visit is a Plug.Conn.
  #
  # It never blocks anybody: a person always gets the check, passes it once and goes on. And a check that breaks stops nobody: whatever goes wrong in
  # here, the visitor gets the page they came for.

  import Plug.Conn, only: [get_req_header: 2]

  alias ScraperCheck.{Address, Data, ListsFile, Net, Page, Passes, Watcher}

  require Logger

  @biggest_form 64 * 1024
  @csrf_cookies ~w(csrftoken csrf_token xsrf-token _csrf)

  @doc "The answer to send instead of the page, or nil for \"go on\": {%{status, headers, body, asking}, conn}, or {nil, conn}."
  def check(check, conn) do
    if own_page(check, conn) do
      {form, conn} = form(conn)
      {safely(fn -> human(check, conn, form) end, fn -> go_on("/", nil) end), conn}
    else
      {safely(fn -> with({reason, address} <- look(check, conn), do: settle(check, conn, reason, address)) end, fn -> nil end), conn}
    end
  end

  # What is behind the check's own address is nothing, so whoever is there goes on.
  defp safely(work, otherwise) do
    work.()
  catch
    :throw, :store_down ->
      otherwise.()

    kind, reason ->
      Logger.error("scraper-check failed, so this visitor wasn't asked: " <> Exception.format(kind, reason, __STACKTRACE__))
      otherwise.()
  end

  defp tell(nil, _, _), do: :ok

  defp tell(callback, conn, reason) do
    callback.(conn, reason)
  catch
    kind, problem -> Logger.error("scraper-check: a callback failed: " <> Exception.format(kind, problem, __STACKTRACE__))
  end

  # ------------------------------------------------------------------ the visit

  # One that was sent twice is one with a comma.
  defp header(conn, name), do: conn |> get_req_header(name) |> Enum.join(if name == "cookie", do: "; ", else: ", ")
  defp header?(conn, name), do: get_req_header(conn, name) != []
  defp agent(conn), do: header(conn, "user-agent")
  defp path(conn), do: decode(conn.request_path)
  defp target(conn), do: if(conn.query_string == "", do: conn.request_path, else: conn.request_path <> "?" <> conn.query_string)

  # URI.decode raises for what isn't right. Here that stays as it is.
  defp decode(text), do: Regex.replace(~r/%([0-9a-fA-F]{2})/, text, fn _, hex -> Base.decode16!(hex, case: :mixed) end)

  # Read one by one, so that an odd cookie of somebody else's doesn't hide the others.
  defp cookies(conn) do
    for piece <- conn |> header("cookie") |> String.split(";"), [name, value] <- [String.split(piece, "=", parts: 2)], reduce: %{} do
      all -> Map.put_new(all, String.trim(name), value |> String.trim() |> String.trim("\""))
    end
  end

  # Whatever was read of it before is in body_params.
  defp form(%{method: "POST", body_params: %Plug.Conn.Unfetched{}} = conn) do
    ours = conn |> header("content-type") |> String.starts_with?("application/x-www-form-urlencoded")

    case ours && Plug.Conn.read_body(conn, length: @biggest_form) do
      {:ok, body, conn} -> {first_ones(body), conn}
      {:more, _, conn} -> {%{}, conn}
      _ -> {%{}, conn}
    end
  end

  defp form(%{method: "POST"} = conn), do: {conn.body_params, conn}
  defp form(conn), do: {%{}, conn}

  defp first_ones(text) do
    pieces = String.split(text, "&")
    pieces = if length(pieces) > 50, do: [], else: pieces

    for piece <- pieces, [name, value] when value != "" <- [String.split(piece, "=", parts: 2)], reduce: %{} do
      all -> Map.put_new(all, plus(name), plus(value))
    end
  end

  defp plus(text), do: text |> String.replace("+", " ") |> decode()
  defp field(form, name), do: with(value when not is_binary(value) <- form[name], do: nil)

  # ------------------------------------------------------------------ whose address is it

  defp ours?(check, address), do: Address.local?(address) or Address.in?(check.proxies, address)

  @doc """
  The visitor's real address, or nil when it can't be told for sure, and how that was found out.

  `address_header` is read only when the connection comes from this server, a private network or a trusted proxy. Every proxy adds an entry on the right,
  so it is read from there, past our own proxies, to the first address that isn't ours: anything further left is only what the visitor typed.

  When that address is Cloudflare's, the visitor is the one Cloudflare names. If it names nobody, nobody is judged: that would be judging everybody at
  once. No address of the connection at all is a server listening on a socket file: only this machine's own proxy gets in there.
  """
  def trace(check, conn) do
    remote = Address.from_tuple(conn.remote_ip)
    said = check.settings.address_header

    {address, how} =
      if said != "" and (is_nil(remote) or ours?(check, remote)) do
        conn |> header(String.downcase(said)) |> String.split(",") |> Enum.reverse() |> past_ours(check, {remote, "the connection itself"})
      else
        {remote, "the connection itself"}
      end

    cond do
      is_nil(address) -> {nil, "no address at all"}
      Address.local?(address) -> {address, how <> ": this server or a private network"}
      Address.in?(check.proxies, address) -> {nil, "one of trusted_proxies, which didn't say who it is"}
      check.settings.behind_cloudflare and cloudflare?(check, address) -> behind_cloudflare(check, conn, address, how)
      true -> {address, how}
    end
  end

  defp past_ours([], _, found), do: found

  defp past_ours([entry | more], check, found) do
    case entry |> String.trim() |> without_port() |> Address.parse() do
      nil ->
        found

      address ->
        if ours?(check, address), do: past_ours(more, check, {address, check.settings.address_header}), else: {address, check.settings.address_header}
    end
  end

  # Some load balancers write 203.0.113.9:51234 or [2001:db8::1]:51234.
  defp without_port("[" <> rest), do: hd(String.split(rest, "]", parts: 2))

  defp without_port(text) do
    case String.split(text, ":") do
      [address, _] -> address
      _ -> text
    end
  end

  defp behind_cloudflare(check, conn, address, how) do
    visitor = conn |> header("cf-connecting-ip") |> Address.parse()

    cond do
      visitor && not Address.local?(visitor) -> {visitor, "CF-Connecting-IP, from Cloudflare"}
      Address.in?(check.asked, address) -> {address, how <> ", one of Cloudflare's own in ask_ips"}
      true -> {nil, "from Cloudflare, which didn't say who it is"}
    end
  end

  def https?(check, conn) do
    said = conn |> header("x-forwarded-proto") |> String.split(",") |> List.last() |> String.trim() |> String.downcase()
    remote = Address.from_tuple(conn.remote_ip)
    conn.scheme == :https or (said == "https" and (is_nil(remote) or ours?(check, remote)))
  end

  # ------------------------------------------------------------------ the rules

  @doc "Switched on, and the check itself can work: it has its keys and its lists."
  def on?(check) do
    settings = check.settings
    settings.enabled and settings.site_key != "" and settings.secret_key != "" and ready?(check)
  end

  @doc "Without lists Google's crawler can't be told from somebody using its name, so then nobody is asked."
  def ready?(check), do: has?(check, "search")

  defp has?(check, group), do: ListsFile.size(check.lists.groups, group, 4) + ListsFile.size(check.lists.groups, group, 6) > 0
  def inside?(check, group, address), do: ListsFile.inside?(check.lists.groups, group, address)
  defp cloudflare?(check, address), do: Address.cloudflare?(address) or inside?(check, "cloudflare", address)

  # Outside the home countries. False too when it can't be told.
  defp abroad?(check, {version, _} = address), do: ListsFile.size(check.lists.groups, "home", version) > 0 and not inside?(check, "home", address)

  defp skipped?(check, path) do
    settings = check.settings

    String.starts_with?(path, Data.rule("not_pages") ++ settings.exempt_paths ++ settings.static_paths) or
      path == hd(String.split(settings.contact, ["?", "#"], parts: 2)) or
      (String.starts_with?(path, "/sitemap") and String.ends_with?(path, [".xml", ".xml.gz", ".txt"]))
  end

  @doc "{:never, why, in words}, or {:address, the visitor's}."
  def left_alone(check, conn) do
    cond do
      conn.method not in ["GET", "HEAD"] ->
        {:never, "not a GET for a page"}

      skipped?(check, path(conn)) ->
        {:never, "not a page (exempt_paths, static_paths, robots.txt...)"}

      finds?(check.allow_names, agent(conn)) ->
        {:never, "its name is in allow_names"}

      true ->
        {address, _} = trace(check, conn)
        if address && Address.local?(address), do: hidden_visitors(check, conn)

        cond do
          is_nil(address) -> {:never, "its address can't be told"}
          why = let_through(check, address, agent(conn)) -> {:never, why}
          true -> {:address, address}
        end
    end
  end

  defp finds?(nil, _), do: false
  defp finds?(pattern, text), do: Regex.match?(pattern, text)

  @doc "Why nobody at this address is ever asked, in words, or nil."
  def let_through(check, address, agent) do
    cond do
      Address.local?(address) -> "this server or a private network"
      inside?(check, "search", address) -> "a search engine's own crawler"
      # By name only while the lists don't have the monitors' addresses.
      inside?(check, "monitors", address) -> "an uptime monitor"
      finds?(Data.pattern("monitors"), agent) and not has?(check, "monitors") -> "an uptime monitor"
      Address.in?(check.allowed, address) -> "in allow_ips"
      true -> nil
    end
  end

  @doc "What the names, the lists and the traffic watcher have on somebody, before looking at what they do."
  def on_a_list(check, address, agent) do
    cond do
      finds?(check.lists.scrapers, agent) or finds?(check.ask_names, agent) -> "name"
      Address.in?(check.asked, address) or inside?(check, "scrapers", address) -> "scraper"
      inside?(check, "vpn", address) -> "vpn"
      # Nobody lives at Cloudflare's: a program on its servers.
      inside?(check, "cloud", address) or cloudflare?(check, address) -> "cloud"
      check.settings.ask_abroad and abroad?(check, address) -> "abroad"
      Watcher.watched?(check, address) -> "watcher"
      true -> nil
    end
  end

  # {reason, address}, or nil. Cheap things first. The sign-in is asked after this, and only when it matters.
  defp look(check, conn) do
    with true <- on?(check), {:address, address} <- left_alone(check, conn) do
      cookies = cookies(conn)

      if pass = Passes.read(check.settings.secret_key, cookies[Passes.cookie()], check.clock.()) do
        # Counted by the pass, not the address: a school behind one address shares no limit, and passing again starts a new count. There is nobody to
        # unwatch, so no address either.
        if Watcher.too_many?(check, "pass:" <> pass, target(conn)), do: {"pages", nil}
      else
        with reason when is_binary(reason) <- reason(check, conn, address, cookies), do: {reason, address}
      end
    else
      _ -> nil
    end
  end

  defp reason(check, conn, address, cookies) do
    agent = agent(conn)
    cookie = check.settings.visitor_cookie

    cond do
      Watcher.hidden?(path(conn), check.settings.not_hidden) ->
        Watcher.watch(check, address, "hidden file", "")
        "watcher"

      Watcher.too_many?(check, Address.format(address), target(conn)) ->
        "pages"

      listed = on_a_list(check, address, agent) ->
        if listed == "watcher", do: Watcher.seen_again(check, address)
        listed

      # Browsers send those headers over https only.
      https?(check, conn) and not browser?(conn, agent) ->
        "browser"

      finds?(Data.pattern("honest"), agent) ->
        nil

      cookie != "" and Watcher.never_keeps_cookies?(check, address, is_map_key(cookies, cookie)) ->
        "watcher"

      straight_there?(check, conn, cookies) ->
        "direct"

      true ->
        nil
    end
  end

  # At one of ask_straight_to, from nowhere (typed in, a bookmark, a link in a message) and with no cookie.
  defp straight_there?(check, conn, cookies) do
    settings = check.settings

    String.starts_with?(path(conn), settings.ask_straight_to) and header(conn, "referer") == "" and
      (not header?(conn, "sec-fetch-site") or header(conn, "sec-fetch-site") == "none") and
      if settings.visitor_cookie != "",
        do: not is_map_key(cookies, settings.visitor_cookie),
        else: Enum.all?(Map.keys(cookies), &(String.downcase(&1) in @csrf_cookies or &1 == Passes.cookie()))
  end

  # Not a program: no name, a program's name, or a browser's name without what it always sends.
  defp browser?(conn, agent) do
    cond do
      agent == "" or finds?(Data.pattern("programs"), agent) ->
        false

      finds?(Data.pattern("honest"), agent) or not String.starts_with?(agent, "Mozilla/") ->
        true

      not header?(conn, "accept-language") ->
        false

      header?(conn, "sec-fetch-mode") ->
        true

      true ->
        case Regex.run(Regex.compile!(Data.rule("sends_fetch_mode")), agent) do
          [_, version] -> version |> String.slice(0, 6) |> String.to_integer() < Data.rule("sends_fetch_mode_since")
          nil -> true
        end
    end
  end

  # Every visitor looks like this server: say so, because then nobody is ever asked.
  defp hidden_visitors(check, conn) do
    if check.settings.address_header == "" and conn.host not in ["", "localhost", "127.0.0.1", "[::1]", "::1"] and
         (header?(conn, "x-forwarded-for") or header?(conn, "x-real-ip")) and :atomics.exchange(check.told, 1, 1) == 0 do
      Logger.warning("scraper-check: visitors come through a proxy, but address_header isn't set, so nobody is asked anything")
    end
  end

  defp settle(check, conn, reason, address) do
    settings = check.settings

    cond do
      settings.signed_in && settings.signed_in.(conn) ->
        if address, do: Watcher.person(check, address, :signed_in)
        nil

      settings.only_watch ->
        asked(check, conn, reason)
        Logger.info("scraper-check would ask: #{reason}")
        nil

      true ->
        asked(check, conn, reason)
        page(check, conn, target(conn), 403, reason, false)
    end
  end

  defp asked(check, conn, reason) do
    Watcher.tally(check, reason)
    tell(check.settings.on_asked, conn, reason)
  end

  # ------------------------------------------------------------------ the check's own page

  defp prefix(conn), do: Enum.map_join(conn.script_name, &("/" <> &1))

  @doc "What comes after the check's own address: \"\", \"/\" or \"/style.css\". nil anywhere else."
  def own_page(check, conn) do
    own = prefix(conn) <> String.trim_trailing(check.settings.human_path, "/")
    path = path(conn)
    rest = String.starts_with?(path, own) && binary_part(path, byte_size(own), byte_size(path) - byte_size(own))
    if rest in ["", "/", "/style.css"], do: rest
  end

  # The form posts here, and passing goes on to the page they wanted.
  defp human(check, conn, form) do
    cond do
      own_page(check, conn) == "/style.css" ->
        sent(200, [{"content-type", "text/css; charset=utf-8"}, {"cache-control", "public, max-age=86400"}], Data.css(), false)

      conn.method not in ["GET", "HEAD", "POST"] ->
        sent(405, [{"content-type", "text/plain"}, {"allow", "GET, HEAD, POST"}], "", false)

      true ->
        onward = Page.next_path(field(form, "next") || first_ones(conn.query_string)["next"] || "/")

        cond do
          not on?(check) -> go_on(onward, nil)
          conn.method != "POST" -> page(check, conn, onward, 200, "", false)
          true -> answered(check, conn, form, onward)
        end
    end
  end

  defp answered(check, conn, form, onward) do
    settings = check.settings
    why = if is_map_key(Data.rule("why"), form["why"]), do: form["why"], else: ""

    if Net.verified?(settings, field(form, Data.get("providers")[settings.provider]["field"]) || "") do
      seconds = settings.pass_hours * 3600
      # They passed, whatever the store does.
      safely(fn -> passed(check, conn, why) end, fn -> nil end)
      go_on(onward, settings.secret_key |> Passes.make(check.clock.() + seconds) |> Passes.header(seconds, https?(check, conn)))
    else
      page(check, conn, onward, 403, why, true)
    end
  end

  defp passed(check, conn, why) do
    tell(check.settings.on_passed, conn, why)
    {address, _} = trace(check, conn)
    if address && not Address.local?(address), do: Watcher.person(check, address, :passed)
    Watcher.tally(check, "passed")
    if why != "", do: Watcher.tally(check, "ok-" <> why)
  end

  defp go_on(where, cookie) do
    location = URI.encode(where, &(URI.char_unreserved?(&1) or URI.char_reserved?(&1) or &1 == ?%))
    cookie = if cookie, do: [{"set-cookie", cookie}], else: []

    %{
      status: 303,
      headers: [{"location", location}, {"content-type", "text/plain"}, {"cache-control", "no-store"}] ++ cookie,
      body: "",
      asking: false
    }
  end

  defp sent(status, headers, body, asking), do: %{status: status, headers: headers, body: body, asking: asking}

  # The check itself. 403 so no search engine or cache keeps it as the page that was asked for.
  defp page(check, conn, onward, status, why, failed) do
    settings = check.settings
    action = prefix(conn) <> settings.human_path
    lang = Page.language(header(conn, "accept-language"))

    page = %Page{
      action: action,
      style: String.trim_trailing(action, "/") <> "/style.css",
      next: Page.next_path(onward),
      why: why,
      failed: failed,
      site_key: settings.site_key,
      provider: Data.get("providers")[settings.provider],
      contact: Page.contact(settings.contact),
      lang: lang,
      words: Data.get("words")[lang],
      nonce: conn.assigns[:scraper_check_nonce]
    }

    html = IO.iodata_to_binary((settings.template || (&Page.html/1)).(page))

    headers = [
      {"content-type", "text/html; charset=utf-8"},
      {"x-robots-tag", "noindex, nofollow"},
      {"cache-control", "max-age=0, no-cache, no-store, must-revalidate, private"},
      {"vary", "Accept-Language, Cookie"}
    ]

    sent(status, headers, html, true)
  end
end
