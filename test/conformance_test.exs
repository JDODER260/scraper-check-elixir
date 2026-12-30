defmodule ScraperCheck.ConformanceTest do
  # The cases every language's version answers alike.
  use ExUnit.Case, async: true

  import Plug.Conn
  import Plug.Test
  import Visitors, only: [start: 1]

  alias ScraperCheck.{Address, Csp, Data, Names, Page, Passes, Source, Watcher}

  @cases "files/conformance.json" |> Path.expand(__DIR__) |> File.read!() |> JSON.decode!()

  defp settings(one, more \\ %{}) do
    all = @cases["base_settings"] |> Map.merge(one["settings"] || %{}) |> Map.merge(more)
    all = if all["lists_file"] == "", do: all, else: Map.put(all, "lists_file", Visitors.lists())
    Enum.map(all, fn {name, value} -> {String.to_existing_atom(name), value} end)
  end

  defp visit(one, method, target) do
    remote =
      with text when is_binary(text) <- one["remote"],
           {:ok, address} <- :inet.parse_address(to_charlist(text)),
           do: address,
           else: (_ -> {:local, ""})

    Enum.reduce(one["headers"], conn(method, target), fn {name, value}, conn ->
      %{conn | req_headers: [{String.downcase(name), value} | conn.req_headers]}
    end)
    |> Map.merge(%{remote_ip: remote, scheme: if(one["https"], do: :https, else: :http)})
  end

  test "who is asked" do
    me = self()

    for one <- @cases["why"] do
      name = start(settings(one) ++ [on_asked: fn _, why -> send(me, {:asked, why}) end, signed_in: & &1.assigns[:signed_in]])

      for step <- one["steps"] do
        pass =
          if step["pass"] not in [nil, ""] do
            id = :sha256 |> :crypto.hash(step["pass"]) |> binary_part(0, 8) |> Base.encode16(case: :lower)
            text = "v1.#{id}.99999999999"
            ["#{Passes.cookie()}=#{text}.#{Passes.signature("secret-key", text)}"]
          end

        cookies = for({name, value} <- step["cookies"] || %{}, do: "#{name}=#{value}") ++ (pass || [])
        conn = step |> visit(step["method"], step["path"]) |> assign(:signed_in, step["signed_in"] == true)
        conn = if cookies == [], do: conn, else: put_req_header(conn, "cookie", Enum.join(cookies, "; "))
        answer = Visitors.send_in(conn, name)

        asked =
          receive do
            {:asked, why} -> why
          after
            0 -> nil
          end

        assert {one["name"], step, asked} == {one["name"], step, step["why"]}
        assert answer.halted == (step["why"] != nil)
      end
    end
  end

  test "whose address" do
    for one <- @cases["visitor"] do
      more = if one["address_header"], do: %{"address_header" => one["address_header"]}, else: %{}
      {address, _} = one |> visit("GET", "/") |> ScraperCheck.trace(start(settings(one, more)))
      assert {one, address} == {one, one["visitor"]}
    end
  end

  test "reading the lists" do
    for one <- @cases["reading"] do
      found = Source.read(one["format"], one["text"], ["US"], Data.get("names"))
      rows = Map.new(found, fn {version, rows} -> {to_string(version), for({first, last} <- rows, do: [to_string(first), to_string(last)])} end)
      assert {one["format"], rows} == {one["format"], one["spans"]}
    end
  end

  test "the small ones" do
    works = %{
      "hidden" => &Watcher.hidden?(&1, []),
      "local" => &Address.local?(Address.parse(&1)),
      "parse" => fn text -> with address when address != nil <- Address.parse(text), do: Address.format(address) end,
      "next" => &Page.next_path/1,
      "language" => &Page.language/1,
      "contact" => fn text -> with %{} = link <- Page.contact(text), do: %{"href" => link.href, "text" => link.text} end
    }

    for {part, work} <- works do
      assert map_size(@cases[part]) > 0
      for {text, right} <- @cases[part], do: assert({part, text, work.(text)} == {part, text, right})
    end

    for one <- @cases["mostly_without"], do: assert(Watcher.mostly_without?(one["without"], one["kept"], one["seconds"]) == one["program"])

    hosts = Data.get("providers")["turnstile"]["hosts"]
    for one <- @cases["csp"], do: assert({one, one["before"] |> Csp.read() |> Csp.with_check(hosts) |> Map.new()} == {one, one["after"]})
    for one <- @cases["pass"], do: assert({one, Passes.read(one["secret"], one["cookie"], one["now"]) || ""} == {one, one["id"]})

    for one <- @cases["names"] do
      assert {one["what"], match?({:ok, _}, Names.checked(one["names"] || Data.get("names")))} == {one["what"], one["ok"]}
    end

    looked_at = Map.keys(works) ++ ~w(about base_settings why visitor reading mostly_without csp pass names)
    assert Map.keys(@cases) -- looked_at == []
  end
end
