defmodule ScraperCheck.Store do
  @moduledoc """
  Where things are counted and remembered: a module with these functions, given as `store: {MyStore, what it needs}`.

  Keys and values are text. A store that raises or exits stops nobody: the visitor is let through, and the store is left alone for a few seconds.
  """

  @doc "Only if the key isn't there; whether it was put there."
  @callback add(ref :: term, key :: String.t(), value :: String.t(), seconds :: pos_integer) :: boolean
  @doc "One more, and how many there are now. A new key starts at 1 and lives that long."
  @callback incr(ref :: term, key :: String.t(), seconds :: pos_integer) :: pos_integer
  @doc "The value, or nil."
  @callback get(ref :: term, key :: String.t()) :: String.t() | nil
  @callback set(ref :: term, key :: String.t(), value :: String.t(), seconds :: pos_integer) :: any
  @callback delete(ref :: term, key :: String.t()) :: any

  require Logger

  @rest 5_000

  @doc false
  # Does something with the store, or throws :store_down.
  def go(%{store: {module, ref}, down: down}, function, args) do
    if :atomics.get(down, 1) > System.monotonic_time(:millisecond), do: throw(:store_down)

    try do
      apply(module, function, [ref | args])
    catch
      kind, reason ->
        :atomics.put(down, 1, System.monotonic_time(:millisecond) + @rest)
        what = if kind == :error, do: inspect(Exception.normalize(:error, reason).__struct__), else: inspect(kind)
        Logger.error("scraper-check: the store failed (#{what}), so nobody is asked for a moment")
        throw(:store_down)
    end
  end
end
