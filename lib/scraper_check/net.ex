defmodule ScraperCheck.Net do
  @moduledoc false
  # The two things that go over the network: downloading a list, and asking the check's provider.

  alias ScraperCheck.Data

  require Logger

  # No list is near this.
  @biggest 80 * 1024 * 1024

  @doc "{:ok, text} of a list, over https (or a file of the site's own), or {:error, why}."
  def fetch(url, sent_on \\ 0)
  def fetch(_, 6), do: {:error, "sent on too often"}

  def fetch("file://" <> path, _) do
    path = URI.decode(path)
    # file:///C:/lists/mine.txt
    path = if path =~ ~r/\A\/[A-Za-z]:/, do: String.trim_leading(path, "/"), else: path
    with {:error, why} <- File.read(path), do: {:error, to_string(:file.format_error(why))}
  end

  def fetch(url, sent_on) do
    if String.starts_with?(String.downcase(url), "https://") do
      case request(:get, {String.to_charlist(url), [{~c"user-agent", ~c"Mozilla/5.0 (compatible; address list update)"}]}, 120_000) do
        {:ok, {{_, 200, _}, _, body}} when byte_size(body) <= @biggest -> {:ok, body}
        {:ok, {{_, 200, _}, _, _}} -> {:error, "far too big"}
        {:ok, {{_, status, _}, headers, _}} -> sent_on(url, status, List.keyfind(headers, ~c"location", 0), sent_on)
        {:error, why} -> {:error, why |> inspect() |> String.slice(0, 200)}
      end
    else
      {:error, "only https:// and file:// addresses"}
    end
  end

  defp sent_on(url, status, {_, to}, n) when status in 300..399, do: url |> URI.merge(to_string(to)) |> to_string() |> fetch(n + 1)
  defp sent_on(_, status, _, _), do: {:error, "HTTP #{status}"}

  @doc "{:ok, text} of the provider's answer, or {:error, why}."
  def ask(url, fields) do
    case request(:post, {String.to_charlist(url), [], ~c"application/x-www-form-urlencoded", URI.encode_query(fields)}, 5_000) do
      {:ok, {_, _, body}} -> {:ok, body}
      other -> other
    end
  end

  defp request(method, request, timeout) do
    ssl = [
      verify: :verify_peer,
      cacerts: :public_key.cacerts_get(),
      depth: 5,
      customize_hostname_check: [match_fun: :public_key.pkix_verify_hostname_match_fun(:https)]
    ]

    :httpc.request(method, request, [timeout: timeout, connect_timeout: min(timeout, 20_000), autoredirect: false, ssl: ssl], body_format: :binary)
  end

  @doc """
  True if the provider says so, or can't be asked: a person must always be able to go on.

  The visitor's address isn't sent along. None of them needs it.
  """
  def verified?(settings, token) do
    if token == "" or byte_size(token) > 8192 do
      false
    else
      url = Data.get("providers")[settings.provider]["verify_url"]

      with {:ok, text} <- (settings.ask || (&ask/2)).(url, %{"secret" => settings.secret_key, "response" => token}),
           {:ok, %{} = answer} <- JSON.decode(text) do
        answer["success"] == true or wrong_key?(answer["error-codes"])
      else
        _ -> let_through(settings)
      end
    end
  catch
    _, _ -> let_through(settings)
  end

  defp let_through(settings) do
    Logger.warning("scraper-check: #{settings.provider} could not check a visitor; letting them through")
    true
  end

  defp wrong_key?(codes) do
    wrong = is_list(codes) and Enum.any?(codes, &(is_binary(&1) and String.contains?(&1, "secret")))
    if wrong, do: Logger.error("scraper-check: the secret key is wrong, so everybody who answers the check gets through")
    wrong
  end
end
