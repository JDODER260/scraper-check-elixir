defmodule ScraperCheck.Source do
  @moduledoc false
  # Where an address list comes from, and how to read it.
  #
  # This library contains no lists: your server downloads them from the people who make them. The addresses and terms are in sources.json. The ones that
  # are off have terms you must read yourself first; name them in `lists_on`.

  alias ScraperCheck.{Data, ListsFile, Names}

  # The formats a list of your own may have.
  @your_own ~w(lines prefixes)

  @doc "A downloaded list as %{4 => ranges, 6 => ranges}. Raises for one that isn't what it was."
  def read("lines", text, _, _), do: text |> lines() |> ListsFile.spans()
  def read("prefixes", text, _, _), do: ListsFile.spans(values(JSON.decode!(text)["prefixes"], ["ipv4Prefix", "ipv6Prefix"]))

  def read("aws", text, _, _) do
    all = JSON.decode!(text)
    ListsFile.spans(values(all["prefixes"], ["ip_prefix"]) ++ values(all["ipv6_prefixes"], ["ipv6_prefix"]))
  end

  def read("oracle", text, _, _), do: ListsFile.spans(for region <- JSON.decode!(text)["regions"], one <- values(region["cidrs"], ["cidr"]), do: one)

  # ip-location-db's files: first and last address as numbers (IPv6: made those of the /64), and the country, or a number and the owner.
  def read(format, text, home_countries, names) do
    codes = Enum.map(home_countries, &String.upcase/1)
    {column, wanted} = if format == "home", do: {2, &(&1 in codes)}, else: {-1, Names.company(names, format)}

    # A company has many networks, so what was found out about it is remembered.
    {rows, _} =
      text
      |> :binary.split("\n", [:global])
      |> Enum.reduce({%{4 => [], 6 => []}, %{}}, fn line, {rows, known} ->
        case row(String.trim_trailing(line, "\r")) do
          [first, last, _ | _] = row ->
            {version, range} = range(String.to_integer(first), String.to_integer(last))
            owner = Enum.at(row, column)
            known = Map.put_new_lazy(known, owner, fn -> wanted.(owner) end)
            {if(known[owner], do: Map.update!(rows, version, &[range | &1]), else: rows), known}

          _ ->
            {rows, known}
        end
      end)

    ListsFile.both(rows)
  end

  defp range(first, last) when first in 0..last//1 and last <= 0xFFFFFFFF, do: {4, {first, last}}

  defp range(first, last) when first in 0..last//1 and last < 0x100000000000000000000000000000000,
    do: {6, {Bitwise.bsr(first, 64), Bitwise.bsr(last, 64)}}

  defp range(_, _), do: raise(ArgumentError, "an address that can't be")

  # One address or network a line; a CSV's first column; more after a ; # or , is left out.
  defp lines(text) do
    text
    |> String.split(["\r\n", "\n"])
    |> Enum.map(&(&1 |> String.trim() |> String.split(~r/[;#,\s]/, parts: 2) |> hd()))
    |> Enum.filter(&(&1 =~ ~r/\A\d|:/))
  end

  defp values(rows, names) when is_list(rows) do
    for row <- rows, said = Enum.find_value(names, &row[&1]), is_binary(said), do: said
  end

  defp values(_, _), do: raise(ArgumentError, "not the list it was")

  # A row of a CSV, maybe with a company's name in quotes: 1,2,3,"Shop, Inc".
  defp row(line) do
    if :binary.match(line, "\"") == :nomatch do
      :binary.split(line, ",", [:global])
    else
      ~r/(?:\A|,)(?:"((?:[^"]|"")*)"|([^,]*))/
      |> Regex.scan(line, capture: :all_but_first)
      |> Enum.map(fn
        [quoted] -> String.replace(quoted, "\"\"", "\"")
        [_, plain] -> plain
        [] -> ""
      end)
    end
  end

  @doc "What is wrong with `lists_on`, `lists_off` and `extra_lists`, in words."
  def problems(settings) do
    all = Data.get("sources")

    for(name <- settings.lists_on ++ settings.lists_off, not is_map_key(all, name), do: "There is no list called #{inspect(name)}.") ++
      for(name <- settings.lists_off, all[name]["needed"], do: "#{inspect(name)} can't be left out: the check needs it.") ++
      for {name, list} <- settings.extra_lists, said = problem(list), do: "#{inspect(name)}: #{said}"
  end

  defp problem(list) do
    cond do
      list[:group] not in Data.groups() or list[:group] == "home" -> "there is no group #{inspect(list[:group])}."
      not String.starts_with?(to_string(list[:url]), ["https://", "file://"]) -> "only https:// and file:// addresses."
      (list[:format] || "lines") not in @your_own -> "the format is one of #{Enum.join(@your_own, ", ")}."
      true -> nil
    end
  end

  @doc "The lists a site uses: [%{name, group, url, format, needed}]."
  def wanted(settings) do
    ours =
      for {name, one} <- Enum.sort(Data.get("sources")),
          one["on"] != false or name in settings.lists_on,
          one["needed"] == true or name not in settings.lists_off,
          one["group"] != "home" or settings.home_countries != [],
          do: %{name: name, group: one["group"], url: one["url"], format: one["format"] || "lines", needed: one["needed"] == true}

    ours ++
      for {name, list} <- settings.extra_lists,
          do: %{name: to_string(name), group: list[:group], url: list[:url], format: list[:format] || "lines", needed: false}
  end
end
