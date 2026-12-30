ExUnit.start()

defmodule Visitors do
  @moduledoc false
  # Made-up visitors, who are in test-lists.bin. No provider is ever called: "good" passes, everything else doesn't.

  import Plug.Test
  import Plug.Conn

  @lists Path.expand("files/test-lists.bin", __DIR__)
  @agent "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"

  def lists, do: @lists
  def home, do: "8.20.30.40"
  def cloud, do: "3.10.20.30"
  def google, do: "66.249.64.5"

  def start(settings \\ []) do
    name = :"check#{System.unique_integer([:positive])}"

    ours = [
      name: name,
      site_key: "site-key",
      secret_key: "secret-key",
      lists_file: @lists,
      address_header: "X-Real-IP",
      clock: fn -> 1_800_000_000.0 end,
      fetch: fn _ -> {:error, "not in tests"} end,
      ask: fn _, %{"response" => token} -> {:ok, JSON.encode!(%{success: token == "good"})} end
    ]

    ExUnit.Callbacks.start_supervised!({ScraperCheck, Keyword.merge(ours, settings)}, id: name)
    name
  end

  # More headers; an empty one leaves it out.
  def visit(address, target, more \\ [], method \\ :get, body \\ nil) do
    ours = %{"user-agent" => @agent, "accept-language" => "en-US,en;q=0.9", "sec-fetch-mode" => "navigate", "x-real-ip" => address}

    ours
    |> Map.merge(Map.new(more))
    |> Enum.reject(fn {_, value} -> value == "" end)
    |> Enum.reduce(conn(method, target, body), fn {header, value}, conn -> put_req_header(conn, header, value) end)
    |> Map.put(:scheme, :https)
  end

  def send_in(conn, name), do: ScraperCheck.Plug.call(conn, ScraperCheck.Plug.init(name: name))
  def ask(name, address, target, more \\ []), do: address |> visit(target, more) |> send_in(name)

  def post(name, address, form) do
    address |> visit("/are-you-human/", [{"content-type", "application/x-www-form-urlencoded"}], :post, URI.encode_query(form)) |> send_in(name)
  end

  def pass(name, address), do: post(name, address, %{"cf-turnstile-response" => "good"})
  def said(conn, header), do: conn |> get_resp_header(header) |> Enum.join(", ")
  def went_to(conn), do: "#{conn.status} #{said(conn, "location")}"
end
