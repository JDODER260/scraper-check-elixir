defmodule ScraperCheck.Address do
  @moduledoc false
  # An internet address: {4, number} or {6, number}. And networks, as {version, first, last}.

  import Bitwise

  @four ~S"(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}"

  @doc "The address, or nil. An IPv4 one dressed as IPv6 is undressed, and a zone (%eth0) is left out."
  def parse(text) when is_binary(text) and byte_size(text) <= 100 do
    case String.split(String.trim(text), "%") do
      [plain] -> plain(exact(plain))
      [start, zone] when zone != "" -> if not String.contains?(zone, "/") and String.contains?(start, ":"), do: plain(exact(start))
      _ -> nil
    end
  end

  def parse(_), do: nil

  @doc "Out of Plug's remote_ip. A socket file has none."
  def from_tuple({_, _, _, _} = four), do: {4, number_of(four, 8)}
  def from_tuple({_, _, _, _, _, _, _, _} = six), do: plain({6, number_of(six, 16)})
  def from_tuple(_), do: nil

  defp plain({6, n}) when n >>> 32 == 0xFFFF, do: {4, n &&& 0xFFFFFFFF}
  defp plain(address), do: address

  defp exact(text) do
    chars = String.to_charlist(text)

    if String.contains?(text, ":") do
      with false <- Regex.match?(~r/\.0\d|:0\d+\./, text),
           {:ok, six} <- :inet.parse_ipv6strict_address(chars),
           do: {6, number_of(six, 16)},
           else: (_ -> nil)
    else
      # Without this check 010.0.0.1 would be 8.0.0.1.
      with true <- Regex.match?(Regex.compile!("\\A(?:#{@four})\\z"), text),
           {:ok, four} <- :inet.parse_ipv4strict_address(chars),
           do: {4, number_of(four, 8)},
           else: (_ -> nil)
    end
  end

  defp number_of(tuple, bits), do: tuple |> Tuple.to_list() |> Enum.reduce(0, &(&2 <<< bits ||| &1))

  @doc "What the lists go by: the number, or for IPv6 the one of its /64."
  def number({4, n}), do: n
  def number({6, n}), do: n >>> 64

  @doc "How an address is written down: itself, or for IPv6 its /64 (one home, or one server)."
  def name({4, _} = address), do: format(address)
  def name({6, n}), do: format({6, (n >>> 64) <<< 64}) <> "/64"

  def format({4, n}), do: Enum.map_join([24, 16, 8, 0], ".", &(n >>> &1 &&& 255))

  def format({6, n}) do
    groups = for i <- 7..0//-1, do: n >>> (16 * i) &&& 0xFFFF
    {from, most} = longest_gap(groups)
    hex = fn some -> Enum.map_join(some, ":", &String.downcase(Integer.to_string(&1, 16))) end
    if most < 2, do: hex.(groups), else: hex.(Enum.take(groups, from)) <> "::" <> hex.(Enum.drop(groups, from + most))
  end

  defp longest_gap(groups) do
    for from <- 0..7, reduce: {0, 0} do
      {_, most} = best ->
        size = groups |> Enum.drop(from) |> Enum.take_while(&(&1 == 0)) |> length()
        if size > most, do: {from, size}, else: best
    end
  end

  @doc "The first and last address of 203.0.113.0/24, or of one address. nil for anything else."
  def range(text) when is_binary(text) and byte_size(text) <= 100 do
    [start | size] = String.split(String.trim(text), "/", parts: 2)

    with {version, n} <- exact(start), bits = if(version == 4, do: 32, else: 128), size when size in 0..bits//1 <- size(size, bits) do
      free = (1 <<< (bits - size)) - 1
      {version, n - (n &&& free), n ||| free}
    else
      _ -> nil
    end
  end

  def range(_), do: nil

  defp size([], bits), do: bits
  defp size([text], _), do: if(text =~ ~r/\A\d{1,3}\z/, do: String.to_integer(text))

  # ------------------------------------------------------------------ small, fixed piles of networks: of the settings, or of this computer's own

  def networks(texts), do: texts |> Enum.map(&range/1) |> Enum.reject(&is_nil/1)

  @doc "IPv6 ones count by their /64, unless `whole`."
  def in?(networks, {version, n} = address, whole \\ false) do
    Enum.any?(networks, fn {other, first, last} ->
      other == version and
        if(whole or version == 4, do: n in first..last//1, else: number(address) in number({6, first})..number({6, last})//1)
    end)
  end

  @doc "This computer or a private network: the proxy beside the site, a health check, tests."
  def local?(address), do: in?(own("local"), address, true) and not in?(own("local_except"), address, true)

  @doc "Cloudflare's edge, for when a file of lists has none."
  def cloudflare?(address), do: in?(own("cloudflare"), address)

  defp own(name) do
    with nil <- :persistent_term.get({__MODULE__, name}, nil) do
      made = networks(ScraperCheck.Data.get("networks")[name])
      :persistent_term.put({__MODULE__, name}, made)
      made
    end
  end
end
