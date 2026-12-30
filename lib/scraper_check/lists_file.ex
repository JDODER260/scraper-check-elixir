defmodule ScraperCheck.ListsFile do
  @moduledoc false
  # The packed file the address lists are kept in. Every language's version reads and writes the same one.
  #
  # ADDRLST1, the length of the head (4 bytes, little-endian), the head (JSON), and then for each group, for IPv4 (4 bytes a number) and for IPv6
  # (8 bytes: the /64), all first addresses and then all last ones. The numbers stay packed in memory too: {how many, firsts, lasts}.

  alias ScraperCheck.{Address, Data}

  @magic "ADDRLST1"
  @biggest_head 1024 * 1024
  @none {0, "", ""}

  # ------------------------------------------------------------------ ranges: [{first, last}], sorted, with everything that overlaps or touches made one

  def joined(rows) do
    rows
    |> Enum.sort()
    |> Enum.reduce([], fn
      {first, last}, [{start, stop} | rest] when first <= stop + 1 -> [{start, max(stop, last)} | rest]
      row, out -> [row | out]
    end)
    |> Enum.reverse()
  end

  @doc "Addresses and networks as %{4 => ranges, 6 => ranges}. What isn't one is left out."
  def spans(texts) do
    texts
    |> Enum.map(&Address.range/1)
    |> Enum.reject(&is_nil/1)
    |> Enum.group_by(&elem(&1, 0), fn {version, first, last} -> {Address.number({version, first}), Address.number({version, last})} end)
    |> both()
  end

  def both(rows), do: Map.new([4, 6], &{&1, joined(Map.get(rows, &1, []))})

  # ------------------------------------------------------------------ the file

  defp bits(4), do: 32
  defp bits(6), do: 64

  @doc "Writes it beside the old file, then swaps it in, so never half a file."
  def save!(path, groups, sources, built) do
    all = for group <- Data.groups(), version <- [4, 6], do: {group, version, get_in(groups, [group, version]) || []}
    counts = Map.new(all, fn {group, version, rows} -> {"#{group}.#{version}", length(rows)} end)
    head = JSON.encode!(%{built: built, sources: sources, counts: counts})

    body =
      for {_, version, rows} <- all, side <- [0, 1] do
        size = bits(version)
        for row <- rows, into: <<>>, do: <<elem(row, side)::little-size(size)>>
      end

    swap_in!(path, [@magic, <<byte_size(head)::little-32>>, head, body])
  end

  def swap_in!(path, content) do
    File.mkdir_p!(Path.dirname(path))
    part = "#{path}.#{Base.encode16(:crypto.strong_rand_bytes(6))}.part"

    try do
      File.write!(part, content, [:exclusive])
      File.rename!(part, path)
    after
      File.rm(part)
    end
  end

  @doc "When a file's lists were made; 0 if there is no good file there."
  def built(path) do
    case File.open(path, [:read, :binary, :raw], &head/1) do
      {:ok, {built, _, _}} -> built
      _ -> 0
    end
  end

  defp head(file) do
    with {:ok, <<@magic, size::little-32>>} when size <= @biggest_head <- :file.read(file, 12),
         {:ok, <<text::binary-size(^size)>>} <- :file.read(file, size),
         {:ok, %{"built" => built, "counts" => %{} = counts}} when is_integer(built) <- JSON.decode(text) do
      {built, counts, 12 + size}
    else
      _ -> :odd
    end
  end

  @doc "{:ok, built, groups}, or :error for a short or odd file."
  def read(path) do
    with {:ok, {built, counts, start}} <- File.open(path, [:read, :binary, :raw], &head/1),
         {:ok, <<_::binary-size(^start), rest::binary>>} <- File.read(path),
         {:ok, groups} <- cut(for(group <- Data.groups(), version <- [4, 6], do: {group, version}), counts, rest, %{}) do
      {:ok, built, groups}
    else
      _ -> :error
    end
  end

  # More than the groups known here is a newer version's.
  defp cut([], _, _, groups), do: {:ok, groups}

  defp cut([{group, version} | more], counts, rest, groups) do
    count = Map.get(counts, "#{group}.#{version}", 0)
    size = if is_integer(count) and count >= 0, do: count * div(bits(version), 8), else: byte_size(rest) + 1

    case rest do
      <<firsts::binary-size(^size), lasts::binary-size(^size), rest::binary>> ->
        cut(more, counts, rest, Map.put(groups, {group, version}, {count, firsts, lasts}))

      _ ->
        :error
    end
  end

  def size(groups, group, version), do: elem(Map.get(groups, {group, version}, @none), 0)

  def inside?(groups, group, {version, _} = address) do
    {count, firsts, lasts} = Map.get(groups, {group, version}, @none)
    number = Address.number(address)
    after_it = later(firsts, bits(version), number, 0, count)
    after_it > 0 and number <= at(lasts, bits(version), after_it - 1)
  end

  # The first one that begins after the number.
  defp later(_, _, _, low, high) when low >= high, do: low

  defp later(firsts, bits, number, low, high) do
    middle = div(low + high, 2)
    if at(firsts, bits, middle) > number, do: later(firsts, bits, number, low, middle), else: later(firsts, bits, number, middle + 1, high)
  end

  defp at(numbers, bits, i) do
    before = i * bits
    <<_::size(^before), number::little-size(^bits), _::binary>> = numbers
    number
  end
end
