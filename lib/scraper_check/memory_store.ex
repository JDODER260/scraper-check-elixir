defmodule ScraperCheck.MemoryStore do
  @moduledoc """
  In this program's own memory: with three servers the limits are about three times as high, and a restart forgets everything.

  It never holds many more than 100,000 pages and page counts, and 100,000 watched addresses and people: apart, so that a flood of visitors can't push
  the watched addresses out.
  """

  @behaviour ScraperCheck.Store

  @a_day 86_400

  @doc false
  # The tables belong to who makes them. Rows are {key, value, until}.
  def new(clock, most \\ 100_000) do
    table = fn -> :ets.new(__MODULE__, [:set, :public, read_concurrency: true, write_concurrency: true]) end
    %{pages: table.(), kept: table.(), clock: clock, most: most, owner: self(), full: :atomics.new(1, [])}
  end

  @doc false
  # Takes away what has run out, and of a table that is too full the ones that would run out first. For the owner, now and then.
  def sweep(ref) do
    now = ref.clock.()

    for table <- [ref.pages, ref.kept] do
      :ets.select_delete(table, [{{:_, :_, :"$1"}, [{:"=<", :"$1", now}], [true]}])
      over = :ets.info(table, :size) - ref.most

      if over > 0 do
        table
        |> :ets.select([{{:"$1", :_, :"$2"}, [], [{{:"$2", :"$1"}}]}])
        |> Enum.sort()
        |> Enum.take(over + div(ref.most, 10))
        |> Enum.each(fn {_, key} -> :ets.delete(table, key) end)
      end
    end

    :atomics.put(ref.full, 1, 0)
  end

  defp table(ref, seconds), do: if(seconds >= @a_day, do: ref.kept, else: ref.pages)

  defp find(ref, key) do
    now = ref.clock.()

    Enum.find_value([ref.pages, ref.kept], fn table ->
      case :ets.lookup(table, key) do
        [{_, value, until}] when until > now ->
          {table, value}

        [row] ->
          :ets.delete_object(table, row)
          nil

        [] ->
          nil
      end
    end)
  end

  defp watch_size(ref, table) do
    if :ets.info(table, :size) > ref.most and :atomics.exchange(ref.full, 1, 1) == 0, do: send(ref.owner, :sweep)
  end

  @impl true
  def add(ref, key, value, seconds) do
    table = table(ref, seconds)
    new = is_nil(find(ref, key)) and :ets.insert_new(table, {key, value, ref.clock.() + seconds})
    if new, do: watch_size(ref, table)
    new
  end

  @impl true
  def incr(ref, key, seconds) do
    {table, _} = find(ref, key) || {table(ref, seconds), nil}
    n = :ets.update_counter(table, key, {2, 1}, {key, 0, ref.clock.() + seconds})
    if n == 1, do: watch_size(ref, table)
    n
  end

  @impl true
  def get(ref, key) do
    with {_, value} <- find(ref, key), do: to_string(value)
  end

  @impl true
  def set(ref, key, value, seconds) do
    delete(ref, key)
    table = table(ref, seconds)
    :ets.insert(table, {key, value, ref.clock.() + seconds})
    watch_size(ref, table)
  end

  @impl true
  def delete(ref, key) do
    :ets.delete(ref.pages, key)
    :ets.delete(ref.kept, key)
  end
end
