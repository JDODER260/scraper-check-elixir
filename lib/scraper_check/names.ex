defmodule ScraperCheck.Names do
  @moduledoc false
  # Names: of scrapers, of hosting and VPN companies, and of the AI crawlers for robots.txt.
  #
  # They are in names.json. With `update_names` the weekly update also downloads the newest ones from django-scraper-check's page on GitHub. What comes
  # from there is treated as a stranger's: plain names only, never patterns, not too many, and none that a real browser, a search engine or a link
  # preview has.

  alias ScraperCheck.{Data, ListsFile}

  @kinds ~w(scrapers hosting vpn not_hosting robots)
  @url "https://raw.githubusercontent.com/JDODER260/django-scraper-check/main/scraper_check/data/names.json"

  def url, do: @url

  @doc "{:ok, names} or {:error, what is wrong with them}."
  def checked(given) do
    with %{} <- given, true <- Enum.all?(@kinds, &(is_list(given[&1]) and Enum.all?(given[&1], fn name -> is_binary(name) end))) do
      names = Map.take(given, @kinds)
      plain = Regex.compile!("\\A(?:#{Data.rule("plain_name")})\\z")

      cond do
        Enum.any?(names, fn {_, all} -> length(all) > Data.rule("most_names") end) ->
          {:error, "too many names"}

        odd = Enum.find(Enum.concat(Map.values(names)), &(not Regex.match?(plain, &1))) ->
          {:error, "not a plain name: #{String.slice(odd, 0, 60)}"}

        odd = Enum.find(names["scrapers"], &(String.length(&1) < 5 or innocent?(&1))) ->
          {:error, "#{odd} would match people's browsers or a search engine"}

        odd = Enum.find(names["hosting"] ++ names["vpn"], &home?/1) ->
          {:error, "#{odd} would match people's home connections"}

        true ->
          {:ok, names}
      end
    else
      _ -> {:error, "not a list of names"}
    end
  end

  defp innocent?(name), do: Enum.any?(Data.rule("innocent"), &String.contains?(String.downcase(&1), String.downcase(name)))

  defp home?(name) do
    small = String.downcase(name)
    Enum.any?(Data.rule("home_companies"), &(String.contains?(&1, small) or String.contains?(small, &1)))
  end

  @doc "The downloaded ones if they are there and good, or our own."
  def load(path) do
    with true <- is_binary(path), {:ok, text} <- File.read(path), {:ok, given} <- JSON.decode(text), {:ok, names} <- checked(given) do
      names
    else
      _ -> Data.get("names")
    end
  end

  def save(_, nil), do: {:error, "there is nowhere to keep them"}

  def save(text, path) do
    with {:ok, given} <- JSON.decode(text), {:ok, names} <- checked(given) do
      ListsFile.swap_in!(path, JSON.encode!(names))
    else
      {:error, why} when is_binary(why) -> {:error, why}
      _ -> {:error, "not JSON"}
    end
  end

  @doc "Whether the owner of a network, as the routing tables name it, is a \"hosting\" or a \"vpn\" company."
  def company(names, kind) do
    yes = words(names[kind])
    no = words(names["not_hosting"])

    fn owner ->
      plain = String.replace(owner, ["-", "_", ","], " ")
      (Regex.match?(yes, plain) or (kind == "hosting" and Regex.match?(Data.pattern("host_in_it"), plain))) and not Regex.match?(no, plain)
    end
  end

  defp words(names), do: Regex.compile!("(?<![a-z0-9])(?:#{Enum.map_join(names, "|", &Regex.escape/1)})(?![a-z0-9])", "i")
end
