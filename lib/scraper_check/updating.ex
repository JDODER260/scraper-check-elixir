defmodule ScraperCheck.Updating do
  @moduledoc false
  # Downloading the lists: when asked to, or by the site itself (`auto_update`).

  alias ScraperCheck.{ListsFile, Names, Net, Source}

  require Logger

  # Seconds before a failed update by the site itself is tried again.
  @try_again 6 * 60 * 60
  # One that never finished, because the site was restarted in the middle.
  @cut_off 30 * 60

  @doc """
  Downloads every list and saves the file: {:ok, [{name, how many}]}, or {:error, why}.

  One list being down is only reported, unless it is a needed one. A pile that came back far too small or too wide is refused, and the old file kept.
  """
  def update(%{lists_file: ""}, _), do: {:error, "lists_file isn't set, so there is nowhere to save the lists."}

  def update(settings, names_path) do
    fetch = settings.fetch || (&Net.fetch/1)

    if settings.update_names do
      # The ones we have are fine.
      with {:ok, text} <- fetch.(Names.url()),
           :ok <- Names.save(text, names_path),
           do: :ok,
           else: ({:error, why} -> warn("newest names: skipped (#{why})"))
    end

    names = Names.load(names_path)

    # One download for two lists, and one text in memory at a time.
    settings
    |> Source.wanted()
    |> Enum.group_by(& &1.url)
    |> Enum.reduce_while({%{}, []}, fn {url, sources}, {piles, counted} ->
      text = fetch.(url)

      sources
      |> Enum.reduce_while({piles, counted}, fn one, {piles, counted} ->
        case read(one, text, settings, names) do
          {:ok, both} ->
            piles = Map.update(piles, one.group, both, &Map.merge(&1, both, fn _, a, b -> ListsFile.joined(a ++ b) end))
            {:cont, {piles, [{one.name, length(both[4]) + length(both[6])} | counted]}}

          {:error, why} when one.needed ->
            {:halt, {:error, "#{one.name}: #{why} (needed; the old file is kept)"}}

          {:error, why} ->
            warn("#{one.name}: skipped (#{why})")
            {:cont, {piles, counted}}
        end
      end)
      |> then(&if match?({:error, _}, &1), do: {:halt, &1}, else: {:cont, &1})
    end)
    |> save(settings)
  end

  defp read(one, {:ok, text}, settings, names) do
    {:ok, Source.read(one.format, text, settings.home_countries, names)}
  rescue
    e -> {:error, e |> Exception.message() |> String.slice(0, 200)}
  end

  defp read(_, {:error, why}, _, _), do: {:error, why}

  defp save({:error, why}, _), do: {:error, why}

  defp save({groups, counted}, settings) do
    case odd(groups, settings.home_countries) do
      [] ->
        counted = Enum.sort(counted)
        ListsFile.save!(settings.lists_file, groups, Map.new(counted), System.os_time(:second))
        {:ok, counted}

      wrong ->
        {:error, "Came back wrong, the old file is kept: #{Enum.join(wrong, ", ")}"}
    end
  end

  # Half a list of a country would send half its people to the check, and so on: refuse those.
  defp odd(groups, home_countries) do
    rows = fn group, version -> get_in(groups, [group, version]) || [] end
    addresses = fn group -> Enum.reduce(rows.(group, 4), 0, fn {first, last}, sum -> sum + last - first + 1 end) end
    # The one whose size is known here.
    usa = Enum.any?(home_countries, &(String.upcase(&1) == "US"))
    home = addresses.("home")
    small_home = home == 0 or (usa and (home < 1_200_000_000 or length(rows.("home", 6)) < 10_000))

    # Gone wrong the other way: nobody's list covers a quarter of the internet.
    # Let through without a look, so these must stay small.
    if(home_countries != [] and small_home, do: ["home countries"], else: []) ++
      if(length(rows.("cloud", 4)) < 1000, do: ["cloud"], else: []) ++
      if(rows.("search", 4) == [], do: ["search"], else: []) ++
      Enum.filter(~w(cloud scrapers vpn), &(addresses.(&1) > 1_100_000_000)) ++
      Enum.filter(~w(search monitors), &(addresses.(&1) > 20_000_000))
  end

  defp warn(text), do: Logger.warning("scraper-check: " <> text)

  @doc "Does the work beside the site's own, if the lists are missing or old and it was asked for. The process, or nil."
  def in_background(settings, work) do
    lock = settings.lists_file <> ".updating"

    if settings.auto_update and settings.enabled and settings.lists_file != "" and
         System.os_time(:second) - ListsFile.built(settings.lists_file) >= settings.update_days * 86_400 and our_turn?(lock) do
      spawn(fn ->
        result =
          try do
            work.()
          catch
            kind, reason -> {:error, Exception.format_banner(kind, reason)}
          end

        case result do
          {:ok, _} ->
            File.rm(lock)
            Logger.info("scraper-check: new address lists")

          {:error, why} ->
            # Tried again in @try_again; the old lists still work.
            Logger.warning("scraper-check: the address lists were not updated: #{why}")
            File.write(lock, "failed")
        end
      end)
    end
  end

  # One server at a time, and after a failure not again for a while.
  defp our_turn?(lock) do
    File.mkdir_p(Path.dirname(lock))

    with {:ok, about} <- File.stat(lock, time: :posix) do
      if System.os_time(:second) - about.mtime > if(about.size == 0, do: @cut_off, else: @try_again), do: File.rm(lock)
    end

    match?(:ok, File.write(lock, "", [:exclusive]))
  end
end
