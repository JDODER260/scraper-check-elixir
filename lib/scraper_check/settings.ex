defmodule ScraperCheck.Settings do
  @moduledoc """
  Every setting, as they are given to `ScraperCheck` in your supervision tree:

    * `:enabled` - False switches the check off. Left out: `true`.
    * `:provider` - Who draws the check: "turnstile", "hcaptcha" or "recaptcha". The two keys come from them. Without both keys, nobody is ever
      asked. Left out: `"turnstile"`.
    * `:site_key` - Left out: SCRAPER_CHECK_SITE_KEY in the environment.
    * `:secret_key` - Left out: SCRAPER_CHECK_SECRET_KEY in the environment.
    * `:lists_file` - Where the address lists are saved. Without that file, nobody is ever asked.
    * `:auto_update` - True = a running site downloads new lists by itself once they are `update_days` old. Leave it false if the command
      update-lists runs from cron or the like. Left out: `false`.
    * `:update_days` - False switches the check off. Left out: `7`.
    * `:update_names` - True = also download the newest names of scrapers from django-scraper-check's page on GitHub. Left out: `false`.
    * `:lists_off` - Lists (by the names in data/sources.json) to leave out. Left out: `[]`.
    * `:lists_on` - Lists to add from the ones that are off. Read their terms first. Left out: `[]`.
    * `:extra_lists` - Lists of your own, by the name you give them: `%{"Office" => %{group: "vpn", url: "https://...", format: "lines"}}`. Left
      out: `%{}`.
    * `:address_header` - The header your own proxy writes the visitor's address in: "X-Real-IP", or "X-Forwarded-For", which is read from the
      right. Empty when there is no proxy.
    * `:trusted_proxies` - Proxies of yours with public addresses (a load balancer, a CDN). Private ones needn't be here. Left out: `[]`.
    * `:behind_cloudflare` - False = Cloudflare isn't in front of this site, so whoever comes from there is a program on its servers, and the
      header it names visitors in (CF-Connecting-IP) is made up. Left out: `true`.
    * `:only_watch` - True = count and log who would be asked, but show the check to nobody. Left out: `false`.
    * `:ask_abroad` - True = also ask everybody from outside `home_countries`. Update the lists after changing those. Left out: `false`.
    * `:home_countries` - Two letters each. Left out: `["US"]`.
    * `:allow_ips` - Addresses or networks that are never asked: your own server's, the office's. Left out: `[]`.
    * `:ask_ips` - Addresses or networks that are always asked. Left out: `[]`.
    * `:ask_names` - Parts of a browser's name (User-Agent) that are always asked. Left out: `[]`.
    * `:allow_names` - Parts of a browser's name that are never asked. Anybody can type a name, so one in here is a way in for whoever reads your
      settings. Left out: `[]`.
    * `:exempt_paths` - Beginnings of addresses that aren't pages: an API, webhooks, downloads. Never asked. Left out: `[]`.
    * `:static_paths` - The same, for the folders your files (pictures, scripts, styles) are in. Left out: `[]`.
    * `:not_hidden` - Beginnings of addresses that are never taken for hidden files, like "/wp-login.php" on a WordPress site. Left out: `[]`.
    * `:visitor_cookie` - A cookie EVERY visitor gets on their first page, if your site has one: who never keeps it is a program.
    * `:ask_straight_to` - Beginnings of addresses where a visitor with no cookie and no page before it is asked at once. It can ask real people
      who open a link from an email or a message. Left out: `[]`.
    * `:pages_a_minute` - Different pages one visitor may open in a minute before being asked (again). Left out: `60`.
    * `:pages_an_hour` - The same for an hour. Left out: `600`.
    * `:pass_hours` - How long somebody who passed isn't asked again. Left out: `12`.
    * `:keep_days` - Days an address the traffic watcher caught is kept after it was last seen. Left out: `30`.
    * `:contact` - For who can't do the check: an email address, a phone number, or a page ("/contact/", never asked).
    * `:human_path` - The check's own address. The filter answers it itself. Left out: `"/are-you-human/"`.
    * `:store` - Where things are counted: a module with the behaviour `ScraperCheck.Store` and what it needs, like `{ScraperCheck.RedixStore,
      MyApp.Redix}`. Left out: in this program's own memory.
    * `:signed_in` - A function: the `Plug.Conn` in, true for people who are never asked.
    * `:on_asked` - A function called with the `Plug.Conn` and the reason, when somebody is asked.
    * `:on_passed` - The same, when somebody passed.
    * `:template` - A function that gives the HTML for a `ScraperCheck.Page`: your own page in place of the built-in one.
  """

  alias ScraperCheck.{Address, Data, Page, Source}

  defstruct enabled: true,
            provider: "turnstile",
            site_key: "",
            secret_key: "",
            lists_file: "",
            auto_update: false,
            update_days: 7,
            update_names: false,
            lists_off: [],
            lists_on: [],
            extra_lists: %{},
            address_header: "",
            trusted_proxies: [],
            behind_cloudflare: true,
            only_watch: false,
            ask_abroad: false,
            home_countries: ["US"],
            allow_ips: [],
            ask_ips: [],
            ask_names: [],
            allow_names: [],
            exempt_paths: [],
            static_paths: [],
            not_hidden: [],
            visitor_cookie: "",
            ask_straight_to: [],
            pages_a_minute: 60,
            pages_an_hour: 600,
            pass_hours: 12,
            keep_days: 30,
            contact: "",
            human_path: "/are-you-human/",
            store: nil,
            signed_in: nil,
            on_asked: nil,
            on_passed: nil,
            template: nil,
            clock: nil,
            fetch: nil,
            ask: nil

  @lists ~w(lists_off lists_on trusted_proxies home_countries allow_ips ask_ips ask_names allow_names exempt_paths static_paths not_hidden ask_straight_to)a
  @texts ~w(provider site_key secret_key lists_file address_header visitor_cookie contact human_path)a
  @switches ~w(enabled auto_update update_names behind_cloudflare only_watch ask_abroad)a
  @numbers ~w(update_days pages_a_minute pages_an_hour pass_hours keep_days)a
  @functions [signed_in: 1, on_asked: 2, on_passed: 2, template: 1]

  @doc false
  # An ArgumentError names everything that is wrong.
  def new!(given) do
    keys = [site_key: System.get_env("SCRAPER_CHECK_SITE_KEY"), secret_key: System.get_env("SCRAPER_CHECK_SECRET_KEY")]
    given = Enum.reject(given, fn {_, value} -> is_nil(value) end)
    settings = struct!(__MODULE__, keys |> Enum.reject(fn {_, value} -> is_nil(value) end) |> Keyword.merge(given))

    # The rest would only trip over a wrong kind.
    case kinds(settings) do
      [] -> with [_ | _] = found <- problems(settings), do: raise(ArgumentError, Enum.join(found, "\n"))
      found -> raise ArgumentError, Enum.join(found, "\n")
    end

    settings
  end

  defp kinds(settings) do
    wrong = fn names, what, good ->
      for name <- names, value = Map.get(settings, name), not good.(value), do: "#{name} is #{what}, not #{inspect(value)}."
    end

    wrong.(@lists, "a list of texts", &(is_list(&1) and Enum.all?(&1, fn one -> is_binary(one) end))) ++
      wrong.(@texts, "a text", &is_binary/1) ++
      wrong.(@switches, "true or false", &is_boolean/1) ++
      wrong.(@numbers, "a number above 0", &(is_number(&1) and &1 > 0)) ++
      wrong.([:store], "{a module, what it needs}", &match?({module, _} when is_atom(module), &1)) ++
      if(is_map(settings.extra_lists), do: [], else: ["extra_lists is a map, not #{inspect(settings.extra_lists)}."]) ++
      for {name, arity} <- @functions,
          value = Map.get(settings, name),
          not is_function(value, arity),
          do: "#{name} is a function of #{arity}, not #{inspect(value)}."
  end

  defp problems(settings) do
    providers = Data.get("providers")

    if(is_map_key(providers, settings.provider), do: [], else: ["provider is one of #{Enum.join(Map.keys(providers), ", ")}."]) ++
      for(
        name <- ~w(exempt_paths static_paths not_hidden ask_straight_to)a,
        path <- Map.fetch!(settings, name),
        not String.starts_with?(path, "/"),
        do: "#{name}: #{inspect(path)} doesn't start with a /."
      ) ++
      for(
        name <- ~w(allow_ips ask_ips trusted_proxies)a,
        text <- Map.fetch!(settings, name),
        is_nil(Address.range(text)),
        do: "#{name}: #{inspect(text)} isn't an address or a network."
      ) ++
      Enum.map(Source.problems(settings), &"The lists: #{&1}") ++
      if(settings.human_path =~ ~r/\A(\/[A-Za-z0-9._~-]+)+\/?\z/,
        do: [],
        else: ["human_path is a path of its own on this site, like \"/are-you-human/\", not #{inspect(settings.human_path)}."]
      ) ++
      if(settings.address_header =~ ~r/\A(?!HTTP[_-])[A-Za-z0-9!#$%&'*+.^_`|~-]*\z/i,
        do: [],
        else: ["address_header is the header as it is sent, like \"X-Real-IP\", not #{inspect(settings.address_header)}."]
      )
  end

  @doc false
  # What isn't wrong, but means that nobody is asked, or not what you'd think.
  def worries(settings) do
    asks = settings.enabled

    [
      (settings.contact != "" and is_nil(Page.contact(settings.contact))) &&
        "contact is an email address, a phone number, or a page: '/contact/' or 'https://...'. It isn't shown now.",
      "/" in (settings.exempt_paths ++ settings.static_paths) &&
        "exempt_paths or static_paths has '/' in it, which every address begins with, so nobody is ever asked. To switch the check off, set enabled to false.",
      (settings.ask_abroad and settings.home_countries == []) && "ask_abroad is on without any home_countries, so nobody is asked for being abroad.",
      (asks and settings.only_watch) && "only_watch is on: it counts who would be asked, and asks nobody.",
      (asks and "" in [settings.site_key, settings.secret_key]) && "site_key and secret_key aren't both set, so nobody is asked anything.",
      (asks and settings.lists_file == "") && "lists_file isn't set, so nobody is asked anything."
    ]
    |> Enum.filter(& &1)
  end
end
