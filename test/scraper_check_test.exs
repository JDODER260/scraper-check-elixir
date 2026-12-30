defmodule ScraperCheckTest do
  # What is Elixir's own.
  use ExUnit.Case, async: true

  import ExUnit.CaptureLog
  import Plug.Conn
  import Visitors

  alias ScraperCheck.{Address, ListsFile, MemoryStore, Names, Settings, Watcher}

  @moduletag :tmp_dir

  test "asked once, and going on" do
    name = start(contact: "help@shop.example")
    refute ask(name, home(), "/").halted
    asked = ask(name, cloud(), "/a?b=1&c=2")
    assert asked.status == 403 and asked.halted
    assert asked.resp_body =~ ~s(name="next" value="/a?b=1&amp;c=2") and asked.resp_body =~ "mailto:help@shop.example"
    assert said(asked, "cache-control") =~ "no-store"
    passed = post(name, cloud(), %{"cf-turnstile-response" => "good", "next" => "/a?b=1", "why" => "cloud"})
    assert went_to(passed) == "303 /a?b=1"
    cookie = said(passed, "set-cookie")
    assert String.ends_with?(cookie, "; Path=/; Max-Age=43200; HttpOnly; SameSite=Lax; Secure")
    refute ask(name, cloud(), "/a", [{"cookie", hd(String.split(cookie, ";"))}]).halted
    assert ask(name, cloud(), "/a", [{"cookie", "scraper_check_pass=v1.0123456789abcdef.99999999999.#{String.duplicate("0", 64)}"}]).halted
    assert [{"2027-01-15", %{"cloud" => 2, "passed" => 1, "ok-cloud" => 1} = totals}] = ScraperCheck.totals(1, name)
    assert map_size(totals) == 3
    failed = post(name, cloud(), %{"cf-turnstile-response" => "bad"})
    assert failed.status == 403 and failed.resp_body =~ ~s(role="alert")
  end

  test "a form that was read before it got here" do
    conn = visit(cloud(), "/are-you-human/", [], :post, %{"cf-turnstile-response" => "good", "next" => "/b"})
    assert conn |> send_in(start()) |> went_to() == "303 /b"
  end

  test "never to another site" do
    for {next, to} <- [{"//evil.example", "/"}, {"/café", "/caf%C3%A9"}, {"/x\r\nSet-Cookie: a=b", "/"}, {"/%0d%0ax", "/%0d%0ax"}] do
      assert start() |> post(cloud(), %{"cf-turnstile-response" => "good", "next" => next}) |> went_to() == "303 #{to}"
    end
  end

  test "the page by hand" do
    name = start()
    page = ask(name, home(), "/are-you-human/", [{"accept-language", "de-AT"}])
    assert page.status == 200 and page.resp_body =~ ~s(<html lang="de">)
    assert (home() |> visit("/are-you-human/", [], :put) |> send_in(name)).status == 405
    assert name |> ask(cloud(), "/are-you-human/style.css") |> said("content-type") =~ "text/css"
    assert [enabled: false] |> start() |> ask(home(), "/are-you-human/?next=/a") |> went_to() == "303 /a"
    under = fn target -> cloud() |> visit(target) |> Map.put(:script_name, ["shop"]) |> assign(:scraper_check_nonce, "a\"b") |> send_in(name) end
    assert under.("/shop/item").resp_body =~ ~s(action="/shop/are-you-human/") and under.("/shop/item").resp_body =~ ~s(nonce="a&quot;b")
    assert under.("/shop/are-you-human").status == 200
    own = start(provider: "hcaptcha", template: &"#{&1.provider["css_class"]} #{&1.why}")
    assert ask(own, cloud(), "/").resp_body == "h-captcha cloud"
  end

  test "the site's policy lets the check in, on its page only" do
    name = start()

    sent = fn address ->
      address |> visit("/") |> put_resp_header("content-security-policy", "default-src 'self'") |> send_in(name) |> said("content-security-policy")
    end

    assert sent.(cloud()) =~ "script-src 'self' https://challenges.cloudflare.com"
    assert sent.(home()) == "default-src 'self'"
  end

  test "the watcher" do
    name = start()
    assert ask(name, home(), "/.env").halted and ask(name, home(), "/").halted
    kept = ScraperCheck.kept_about(home(), name)
    assert is_map_key(kept, "scraper_check:watched:8.20.30.40") and not (inspect(kept) =~ ".env")
    pass(name, home())
    refute ask(name, home(), "/other").halted
    ask(name, home(), "/.env")
    refute ask(name, home(), "/third").halted
    ScraperCheck.forget_about(home(), name)
    assert ScraperCheck.kept_about(home(), name) == %{}
    refute [not_hidden: ["/wp-login.php"]] |> start() |> ask(home(), "/WP-login.php") |> Map.get(:halted)
    assert "2600:1f00:0:1:2::3" |> Address.parse() |> Address.name() == "2600:1f00:0:1::/64"
  end

  test "who never keeps the cookie" do
    now = :atomics.new(1, [])
    :atomics.put(now, 1, 1_800_000_000)
    name = start(visitor_cookie: "visitor", clock: fn -> :atomics.get(now, 1) end)
    for _ <- 1..6, do: refute(ask(name, home(), "/a").halted)
    :atomics.add(now, 1, 600)
    assert ask(name, home(), "/a").halted
    :atomics.add(now, 1, 86_400 * 31)
    refute ask(name, home(), "/b", [{"cookie", "visitor=1"}]).halted
  end

  test "files, and only watching" do
    name = start(static_paths: ["/static/"])
    for i <- 1..100, do: refute(ask(name, home(), "/static/#{i}.js").halted)
    name = start(only_watch: true)
    refute ask(name, cloud(), "/").halted
    assert [{_, %{"cloud" => 1}}] = ScraperCheck.totals(1, name)
  end

  test "forged and strange" do
    name = start()
    assert ask(name, cloud(), "/", [{"cf-connecting-ip", google()}]).halted
    twice = visit(google(), "/")
    assert {"3.10.20.30", _} = ScraperCheck.trace(%{twice | req_headers: twice.req_headers ++ [{"x-real-ip", cloud()}]}, name)
    assert ask(name, home(), "/", [{"user-agent", "Mozilla/5.0 Chrome/#{String.duplicate("9", 6000)}"}, {"sec-fetch-mode", ""}]).halted
    odd = cloud() |> visit("/", [{"cookie", "=;;a;=\""}, {"user-agent", "Mozilla/5.0 \xff"}, {"accept-language", "\xff;q=\xff"}, {"referer", "\xff"}])
    assert send_in(%{odd | request_path: "/%ff%zz%"}, name).halted
    assert capture_log(fn -> refute ask(name, home(), "/\xff").halted end) == ""
  end

  defmodule Broken do
    @behaviour ScraperCheck.Store
    def add(_, _, _, _), do: raise("down")
    def incr(_, _, _), do: exit(:down)
    def get(_, _), do: throw(:worse)
    def set(_, _, _, _), do: raise("down")
    def delete(_, _), do: raise("down")
  end

  test "what breaks stops nobody" do
    log =
      capture_log(fn ->
        name = start(store: {Broken, nil})
        refute ask(name, cloud(), "/").halted
        assert pass(name, cloud()).status == 303
        refute [signed_in: fn _ -> raise "x" end] |> start() |> ask(cloud(), "/") |> Map.get(:halted)
        bad = start(template: fn _ -> raise "x" end)
        refute ask(bad, cloud(), "/").halted
        assert ask(bad, cloud(), "/are-you-human/").status == 303
        told = start(on_asked: fn _, _ -> raise "x" end, on_passed: fn _, _ -> exit(:x) end)
        assert ask(told, cloud(), "/").halted
        assert pass(told, cloud()).status == 303

        for said <- [{:error, :down}, {:ok, "what?"}, {:ok, "[]"}, {:ok, ~s({"success": false, "error-codes": ["invalid-input-secret"]})}, :raise] do
          name = start(ask: fn _, _ -> if said == :raise, do: raise("x"), else: said end)
          assert pass(name, cloud()).status == 303
        end
      end)

    assert log =~ "the store failed"
    refute (cloud() |> visit("/") |> ScraperCheck.Plug.call(:not_running)).halted
  end

  test "bad lists", %{tmp_dir: folder} do
    path = Path.join(folder, "a.bin")
    whole = File.read!(lists())
    deep = binary_part(whole, 0, 12) <> String.duplicate("[", 200) <> binary_part(whole, 212, byte_size(whole) - 212)

    for junk <- ["", "ADDRLST1", binary_part(whole, 0, byte_size(whole) - 1), String.duplicate("\0", 500), deep] do
      File.write!(path, junk)
      refute [lists_file: path] |> start() |> ask(cloud(), "/") |> Map.get(:halted)
    end

    File.write!(path, whole)
    name = start(lists_file: path)
    assert ask(name, cloud(), "/").halted
    File.write!(path, binary_part(whole, 0, byte_size(whole) - 9))
    GenServer.call(name, :look)
    assert ask(name, cloud(), "/2").halted
    ListsFile.save!(path, %{"search" => ListsFile.spans([google()])}, %{}, 5)
    GenServer.call(name, :look)
    refute ask(name, cloud(), "/3").halted
  end

  test "an update", %{tmp_dir: folder} do
    path = Path.join(folder, "new.bin")
    assert {:error, why} = [lists_file: path] |> start() |> ScraperCheck.update_lists()
    assert why =~ "needed" and not File.exists?(path)

    fetch = fn url ->
      cond do
        url =~ "names.json" -> {:ok, JSON.encode!(Map.put(ScraperCheck.Data.get("names"), "robots", ["NewestBot"]))}
        url =~ "ipv4-num" or url =~ "ipv6-num" -> {:ok, big(url)}
        url =~ ~r/aws|ip-ranges/ -> {:ok, ~s({"prefixes": [{"ip_prefix": "3.0.0.0/8"}], "ipv6_prefixes": []})}
        url =~ "google" or url =~ "bing" -> {:ok, ~s({"prefixes": [{"ipv4Prefix": "66.249.64.0/24"}]})}
        true -> {:error, "HTTP 404"}
      end
    end

    name = start(lists_file: path, update_names: true, fetch: fetch)
    refute ask(name, cloud(), "/").halted

    capture_log(fn ->
      assert {:ok, counted} = ScraperCheck.update_lists(name)
      assert length(counted) > 3
    end)

    assert ask(name, cloud(), "/").halted and not ask(name, google(), "/").halted
    assert "User-agent: NewestBot" in ScraperCheck.robots_lines(name)
    # Lists as Django's library writes them come out the same.
    {:ok, built, groups} = ListsFile.read(lists())
    assert built > 0 and map_size(groups) > 8
  end

  # Enough of a country and of hosting companies to be believed.
  defp big(url) do
    cond do
      url =~ "country" and url =~ "ipv4" ->
        "0,1300000000,US\n"

      url =~ "country" ->
        Enum.map_join(1..10_001, "\n", fn i ->
          n = 0x2600 * 2 ** 112 + i * 2 ** 65
          "#{n},#{n + 5},US"
        end)

      url =~ "ipv4" ->
        Enum.map_join(1..1500, "\n", &"#{900_000_000 + &1 * 1000},#{900_000_000 + &1 * 1000 + 5},#{&1},Some Hosting")

      true ->
        "1,2,3,Nobody"
    end
  end

  test "mistakes are said at the start" do
    for wrong <- [
          [exempt_paths: ["api"]],
          [allow_ips: ["1.2.3"]],
          [provider: "x"],
          [human_path: "/"],
          [lists_on: ["Nothing"]],
          [lists_off: ["Googlebot"]],
          [address_header: "HTTP_X_REAL_IP"],
          [pages_a_minute: 0],
          [exempt_paths: "/api/"],
          [signed_in: fn -> true end],
          [store: MemoryStore],
          [extra_lists: %{"Mine" => %{group: "nope", url: "https://x.example"}}],
          [extra_lists: %{"Mine" => %{group: "vpn", url: "http://x.example"}}]
        ] do
      assert_raise ArgumentError, fn -> Settings.new!(wrong) end
    end

    assert_raise KeyError, fn -> Settings.new!(exempt_path: []) end
    both = assert_raise ArgumentError, fn -> Settings.new!(provider: "x", human_path: "/") end
    assert both.message =~ "provider" and both.message =~ "human_path"
    assert Settings.worries(Settings.new!(contact: "what", exempt_paths: ["/"])) |> length() == 4
  end

  test "for the owner" do
    name = start()
    assert ScraperCheck.on?(name)
    assert [_, {_, "cloud, home"}, {_, "yes: " <> _}] = ScraperCheck.explain(cloud(), "", name)
    assert [_, {_, "home"}, {_, "not for " <> _}] = ScraperCheck.explain(home(), "", name)
    assert [_, _, {_, "never: a search engine" <> _}] = ScraperCheck.explain(google(), "", name)
    assert_raise ArgumentError, fn -> ScraperCheck.explain("what", "", name) end
    assert ScraperCheck.never_asked?(visit(cloud(), "/robots.txt"), name) and not ScraperCheck.never_asked?(visit(home(), "/"), name)
    assert ["# AI crawlers: please stay out." | more] = ScraperCheck.robots_lines(name)
    assert List.last(more) == "Disallow: /" and Names.url() =~ "https://"
  end

  test "the memory doesn't grow for ever" do
    now = :atomics.new(1, [])
    ref = MemoryStore.new(fn -> :atomics.get(now, 1) end, 100)
    for i <- 1..250, do: MemoryStore.add(ref, "k#{i}", "1", 60)
    assert_receive :sweep
    MemoryStore.sweep(ref)
    assert :ets.info(ref.pages, :size) <= 100
    MemoryStore.set(ref, "a", "x", 90_000)
    assert MemoryStore.get(ref, "a") == "x" and not MemoryStore.add(ref, "a", "y", 60)
    assert MemoryStore.incr(ref, "n", 60) == 1 and MemoryStore.incr(ref, "n", 60) == 2 and MemoryStore.get(ref, "n") == "2"
    :atomics.put(now, 1, 61)
    assert MemoryStore.incr(ref, "n", 60) == 1 and MemoryStore.get(ref, "a") == "x"
    MemoryStore.sweep(ref)
    assert :ets.info(ref.pages, :size) == 1
    counted = 1..50 |> Task.async_stream(fn _ -> MemoryStore.incr(ref, "all", 60) end) |> Enum.map(&elem(&1, 1)) |> Enum.max()
    assert counted == 50 and Watcher.mostly_without?(100, 0, 9999)
  end

  if url = System.get_env("REDIS_URL") do
    test "in a real Redis" do
      redix = start_supervised!({Redix, unquote(url)})
      key = "scraper_check:test:#{System.unique_integer([:positive])}"
      store = ScraperCheck.RedixStore
      assert store.add(redix, key, "a", 60) and not store.add(redix, key, "b", 60) and store.get(redix, key) == "a"
      store.delete(redix, key)
      assert store.get(redix, key) == nil and store.incr(redix, key, 60) == 1 and store.incr(redix, key, 60) == 2
      assert Redix.command!(redix, ["TTL", key]) in 1..60
      store.set(redix, key, "c", 60)
      assert store.get(redix, key) == "c"
      store.delete(redix, key)
      name = start(store: {store, redix})
      assert ask(name, cloud(), "/").halted and hd(ScraperCheck.totals(1, name)) |> elem(1) |> Map.get("cloud") >= 1
      GenServer.stop(redix)
      assert capture_log(fn -> refute ask(name, cloud(), "/").halted end) =~ "the store failed"
    end
  end
end
