defmodule ScraperCheck.Watcher do
  @moduledoc false
  # The traffic watcher: finds addresses that behave like programs, from what they ask for, and counts.
  #
  # * Hidden files: nobody's browser asks for /.env. One request is enough.
  # * Never keeps a cookie: many page loads in a day, and hardly any of them brings back the cookie the site gave out.
  #
  # What it finds gets the check for `keep_days` after it was last seen, never a block. Nobody is watched where somebody signed in in the last
  # `keep_days`, or passed the check in the last `pass_hours` (a program can pay for that).
  #
  # `check` is what ScraperCheck keeps: its settings, its store, its clock. Everything here throws :store_down when the store is.

  alias ScraperCheck.{Address, Data, Store}

  @day 86_400
  @windows [60, 3600]

  def hidden?(path, but_not) do
    Regex.match?(Data.pattern("hidden"), path) and not String.starts_with?(String.downcase(path), Enum.map(but_not, &String.downcase/1))
  end

  @doc "Page loads without the cookie and with it, over that long: is it a program?"
  def mostly_without?(without, kept, seconds) do
    limits = Data.rule("watcher")
    without >= limits["many"] and seconds >= limits["spread_seconds"] and without >= limits["mostly"] * (without + kept)
  end

  # ------------------------------------------------------------------ the names things are kept under

  defp now(check), do: trunc(check.clock.())
  defp day(check, ago), do: (now(check) - ago * @day) |> DateTime.from_unix!() |> DateTime.to_date() |> Date.to_iso8601()
  defp watched(address), do: "scraper_check:watched:" <> Address.name(address)
  defp person(address), do: "scraper_check:person:" <> Address.name(address)
  defp pages(check, who, window, ago), do: "scraper_check:pages:#{window}:#{who}:#{div(now(check), window) - ago}"

  defp get(check, key), do: Store.go(check, :get, [key])
  defp number(check, key), do: with(text when is_binary(text) <- get(check, key), do: String.to_integer(text))
  defp seconds(check, name, unit), do: max(1, trunc(Map.fetch!(check.settings, name) * unit))

  # ------------------------------------------------------------------ watched addresses

  def watched?(check, address), do: get(check, watched(address)) != nil

  @doc "Watch this address from now on. True if it is watched."
  def watch(check, address, reason, detail) do
    if get(check, person(address)) || get(check, person(address) <> ":passed") do
      false
    else
      remember(check, address, reason, detail)
      true
    end
  end

  defp remember(check, address, reason, detail) do
    now = now(check)

    row =
      with text when is_binary(text) <- get(check, watched(address)), {:ok, %{"last_seen" => _} = row} <- JSON.decode(text) do
        row
      else
        _ -> %{"reason" => reason, "detail" => String.slice(detail, 0, 200), "first_seen" => now}
      end

    Store.go(check, :set, [watched(address), JSON.encode!(Map.put(row, "last_seen", now)), seconds(check, :keep_days, @day)])
  end

  @doc "A watched address came back: its time starts again (written down once an hour at most)."
  def seen_again(check, address) do
    if Store.go(check, :add, [watched(address) <> ":seen", "1", 3600]), do: remember(check, address, "", "")
  end

  @doc "Somebody signed in or passed the check here: not watched any more, and not again for a while."
  def person(check, address, :signed_in), do: a_person(check, address, person(address), seconds(check, :keep_days, @day))
  # Under a name of its own, so that it never shortens the other.
  def person(check, address, :passed), do: a_person(check, address, person(address) <> ":passed", seconds(check, :pass_hours, 3600))

  defp a_person(check, address, key, seconds) do
    Store.go(check, :set, [key, "1", seconds])
    Store.go(check, :delete, [watched(address)])
  end

  # ------------------------------------------------------------------ counting

  @doc """
  Counts this page; true once it is over either limit. Only different pages count: some pages reload themselves every few seconds, and nobody copies a
  site by reloading. `who` is an address, or the name of a pass.
  """
  def too_many?(check, who, target) do
    page = :sha256 |> :crypto.hash(target) |> binary_part(0, 8) |> Base.encode16(case: :lower)

    if Store.go(check, :add, ["scraper_check:page:#{who}:#{page}", "1", 3600]) do
      limits = [check.settings.pages_a_minute, check.settings.pages_an_hour]
      counts = for window <- @windows, do: Store.go(check, :incr, [pages(check, who, window, 0), window + 5])
      Enum.any?(Enum.zip(counts, limits), fn {count, limit} -> count > limit end)
    else
      false
    end
  end

  @doc "Counts this page load; true once the address is one that never keeps the cookie."
  def never_keeps_cookies?(check, address, has_cookie) do
    base = "scraper_check:day:#{day(check, 0)}:#{Address.name(address)}"

    if has_cookie do
      Store.go(check, :incr, [base <> ":kept", @day])
      false
    else
      now = now(check)
      Store.go(check, :add, [base <> ":first", to_string(now), @day])
      without = Store.go(check, :incr, [base <> ":without", @day])

      without >= Data.rule("watcher")["many"] and
        mostly_without?(without, number(check, base <> ":kept") || 0, now - (number(check, base <> ":first") || now)) and
        watch(check, address, "never keeps a cookie", "#{without} visits")
    end
  end

  @doc "One more check shown (its reason), or \"passed\", for the owner's daily totals."
  def tally(check, what), do: Store.go(check, :incr, ["scraper_check:tally:#{day(check, 0)}:#{what}", 366 * @day])

  # ------------------------------------------------------------------ for the owner

  def totals(check, days) do
    reasons = Map.keys(Data.rule("why"))
    kinds = reasons ++ ["passed"] ++ Enum.map(reasons, &"ok-#{&1}")

    for ago <- 0..(days - 1)//1 do
      day = day(check, ago)
      {day, for(what <- kinds, n = number(check, "scraper_check:tally:#{day}:#{what}"), into: %{}, do: {what, n})}
    end
  end

  def kept_about(check, address), do: for(key <- names(check, address), value = get(check, key), into: %{}, do: {key, value})
  def forget_about(check, address), do: Enum.each(names(check, address), &Store.go(check, :delete, [&1]))

  defp names(check, address) do
    [watched(address), watched(address) <> ":seen", person(address), person(address) <> ":passed"] ++
      for(ago <- 0..1, what <- ~w(first kept without), do: "scraper_check:day:#{day(check, ago)}:#{Address.name(address)}:#{what}") ++
      for ago <- 0..1, window <- @windows, do: pages(check, Address.format(address), window, ago)
  end
end
