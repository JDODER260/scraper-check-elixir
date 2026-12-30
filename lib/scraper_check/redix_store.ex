defmodule ScraperCheck.RedixStore do
  @moduledoc """
  In Redis (or Valkey), shared by all servers, with a connection of the library `redix` that you have already:

      store: {ScraperCheck.RedixStore, MyApp.Redix}
  """

  @behaviour ScraperCheck.Store
  @compile {:no_warn_undefined, Redix}

  # Both in one go, so that a counter can never be left without an end.
  @incr "redis.call('SET', KEYS[1], 0, 'NX', 'EX', ARGV[1]) return redis.call('INCR', KEYS[1])"
  # A visitor waits for it.
  @timeout 1000

  defp ask(redix, words), do: Redix.command!(redix, words, timeout: @timeout)

  @impl true
  def add(redix, key, value, seconds), do: ask(redix, ["SET", key, value, "NX", "EX", seconds]) == "OK"
  @impl true
  def incr(redix, key, seconds), do: ask(redix, ["EVAL", @incr, 1, key, seconds])
  @impl true
  def get(redix, key), do: ask(redix, ["GET", key])
  @impl true
  def set(redix, key, value, seconds), do: ask(redix, ["SET", key, value, "EX", seconds])
  @impl true
  def delete(redix, key), do: ask(redix, ["DEL", key])
end
