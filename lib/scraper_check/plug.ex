defmodule ScraperCheck.Plug do
  @moduledoc """
  Shows the check to who should get it, and lets everybody else on. Before your router, after your static files and your session:

      plug Plug.Static, ...
      plug ScraperCheck.Plug

  It needs `ScraperCheck` in your supervision tree. When that isn't running, everybody is let on.

  A `content-security-policy` that is set already gets the check's box let in, on the check page only. If yours goes by a nonce, assign it as
  `:scraper_check_nonce` before.
  """

  @behaviour Plug

  import Plug.Conn

  @policies ~w(content-security-policy content-security-policy-report-only)

  @impl true
  def init(options), do: Keyword.get(options, :name, ScraperCheck)

  @impl true
  def call(conn, name) do
    with %{} = check <- ScraperCheck.kept(name), {%{} = answer, conn} <- ScraperCheck.Checker.check(check, conn) do
      conn = if answer.asking, do: let_in(conn, name), else: conn

      answer.headers
      |> Enum.reduce(conn, fn {header, value}, conn -> put_resp_header(conn, header, value) end)
      |> send_resp(answer.status, answer.body)
      |> halt()
    else
      {nil, conn} -> conn
      nil -> conn
    end
  end

  defp let_in(conn, name) do
    for header <- @policies, [_ | _] = policies <- [get_resp_header(conn, header)], reduce: conn do
      conn -> put_resp_header(conn, header, ScraperCheck.csp(Enum.join(policies, ", "), name))
    end
  end
end
