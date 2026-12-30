defmodule ScraperCheck do
  @moduledoc """
  The check itself: a part of your supervision tree, that `ScraperCheck.Plug` asks at every page.

      children = [
        {ScraperCheck, lists_file: "/var/lib/mysite/addresses.bin", auto_update: true, address_header: "x-real-ip"},
        ...
      ]

  `ScraperCheck.Settings` has every setting. A mistake in them is an error when the site starts, that names every one there is.

  The functions here are for you: on a page only you can open, or in a console of the running site (`bin/my_site remote`).
  """

  use GenServer

  alias ScraperCheck.{Address, Checker, Csp, Data, ListsFile, MemoryStore, Names, Settings, Updating, Watcher}

  require Logger

  # Milliseconds between looks for a newer file, and the same while there is no file at all.
  @recheck 600_000
  @recheck_none 15_000
  @sweep 60_000
  # Days.
  @old 30

  @doc "Starts it. Only when you have more than one: `name: :another`, and `plug ScraperCheck.Plug, name: :another`."
  def start_link(settings) do
    {name, settings} = Keyword.pop(settings, :name, __MODULE__)
    GenServer.start_link(__MODULE__, {name, Settings.new!(settings)}, name: name)
  end

  # ------------------------------------------------------------------ for the owner

  @doc "Switched on, and the check itself can work: it has its keys and its lists."
  def on?(name \\ __MODULE__), do: name |> kept!() |> Checker.on?()

  @doc "Whether this visit is something no check may ever stop. For a site that has a check of its own for everybody."
  def never_asked?(conn, name \\ __MODULE__), do: match?({:never, _}, name |> kept!() |> Checker.left_alone(conn))

  @doc "The visitor's real address, or nil when it can't be told for sure, and how that was found out."
  def trace(conn, name \\ __MODULE__) do
    {address, how} = name |> kept!() |> Checker.trace(conn)
    {address && Address.format(address), how}
  end

  @doc """
  Would this address be asked, and why? `agent` is the browser's name (User-Agent). It counts nothing.

      iex> ScraperCheck.explain("203.0.113.9")
      [{"Address", "203.0.113.9"}, {"On the lists as", "nothing"}, {"Asked", "no: the check is off, or has no keys or no lists"}]
  """
  def explain(address, agent \\ "", name \\ __MODULE__) do
    check = kept!(name)
    address = address!(address)
    never = Checker.let_through(check, address, agent)
    reason = if never, do: nil, else: Checker.on_a_list(check, address, agent)
    groups = Enum.filter(Data.groups(), &Checker.inside?(check, &1, address))

    asked =
      cond do
        not Checker.on?(check) -> "no: the check is off, or has no keys or no lists"
        never -> "never: " <> never
        reason -> "yes: " <> Data.rule("why")[reason]
        true -> "not for its address or name. What it does can still change that"
      end

    [{"Address", Address.format(address)}, {"On the lists as", if(groups == [], do: "nothing", else: Enum.join(groups, ", "))}, {"Asked", asked}]
  end

  @doc "Who was asked, day by day, the newest first: `[{\"2026-12-30\", %{\"cloud\" => 12, \"passed\" => 1, \"ok-cloud\" => 1}}, ...]`."
  def totals(days \\ 7, name \\ __MODULE__), do: name |> kept!() |> Watcher.totals(days)

  @doc "The reasons, and their words."
  def reasons, do: Data.rule("why")

  @doc "Everything kept about somebody, for when they ask. Not which pages were opened: that is only kept as fingerprints, for an hour."
  def kept_about(address, name \\ __MODULE__), do: name |> kept!() |> Watcher.kept_about(address!(address))

  @doc "Takes all of that away."
  def forget_about(address, name \\ __MODULE__), do: name |> kept!() |> Watcher.forget_about(address!(address))

  @doc "Days since the address lists in use were made, or nil without any."
  def lists_age(name \\ __MODULE__) do
    check = kept!(name)
    if Checker.ready?(check), do: (System.os_time(:second) - check.lists.built) / 86_400
  end

  @doc "Downloads every list now, which takes a minute or two: `{:ok, [{\"Googlebot\", 128}, ...]}`, or `{:error, why}` and the old file is kept."
  def update_lists(name \\ __MODULE__) do
    check = kept!(name)

    with {:ok, counted} <- Updating.update(check.settings, check.names_path) do
      GenServer.call(name, :look, 60_000)
      {:ok, counted}
    end
  end

  @doc "robots.txt's part for the AI crawlers, as lines."
  def robots_lines(name \\ __MODULE__) do
    names = Names.load(kept!(name).names_path)["robots"]
    ["# AI crawlers: please stay out."] ++ Enum.map(names, &"User-agent: #{&1}") ++ ["Disallow: /"]
  end

  @doc "A Content-Security-Policy header with the check's box let in: for the check page only."
  def csp(policy, name \\ __MODULE__), do: Csp.header_with_check(policy, Data.get("providers")[kept!(name).settings.provider]["hosts"])

  defp address!(text), do: Address.parse(text) || raise(ArgumentError, "#{inspect(text)} isn't an address")

  # ------------------------------------------------------------------ what is kept, where every visit's own process can read it

  @doc false
  def kept(name) do
    with %{} = check <- :persistent_term.get({__MODULE__, name}, nil), do: Map.put(check, :lists, :persistent_term.get({__MODULE__, name, :lists}))
  end

  defp kept!(name), do: kept(name) || raise(ArgumentError, "#{inspect(name)} isn't running. Is it in your supervision tree?")

  @impl true
  def init({name, settings}) do
    Process.flag(:trap_exit, true)
    for worry <- Settings.worries(settings), do: Logger.warning("scraper-check: " <> worry)
    clock = settings.clock || fn -> System.os_time(:millisecond) / 1000 end
    memory = if is_nil(settings.store), do: MemoryStore.new(clock)

    check = %{
      name: name,
      settings: settings,
      clock: clock,
      store: settings.store || {MemoryStore, memory},
      down: :atomics.new(1, []),
      told: :atomics.new(1, []),
      proxies: Address.networks(settings.trusted_proxies),
      allowed: Address.networks(settings.allow_ips),
      asked: Address.networks(settings.ask_ips),
      ask_names: Data.any_of(settings.ask_names),
      allow_names: Data.any_of(settings.allow_names),
      names_path: if(settings.update_names and settings.lists_file != "", do: Path.join(Path.dirname(settings.lists_file), "names.json"))
    }

    :atomics.put(check.down, 1, System.monotonic_time(:millisecond) - 1)
    :persistent_term.put({__MODULE__, name, :lists}, %{built: 0, groups: %{}, scrapers: Data.any_of(Names.load(check.names_path)["scrapers"])})
    :persistent_term.put({__MODULE__, name}, check)
    if memory, do: Process.send_after(self(), :sweep, @sweep)
    send(self(), :next)
    # Read before the first visitor comes: it takes a moment.
    {:ok, look(%{check: check, memory: memory, told_old: false})}
  end

  @impl true
  def handle_info(:look, state) do
    send(self(), :next)
    {:noreply, look(state)}
  end

  def handle_info(:next, state) do
    Process.send_after(self(), :look, if(:persistent_term.get({__MODULE__, state.check.name, :lists}).built == 0, do: @recheck_none, else: @recheck))
    {:noreply, state}
  end

  def handle_info(:sweep, state) do
    if state.memory do
      MemoryStore.sweep(state.memory)
      Process.send_after(self(), :sweep, @sweep)
    end

    {:noreply, state}
  end

  def handle_info(_, state), do: {:noreply, state}

  @impl true
  def handle_call(:look, _, state), do: {:reply, :ok, look(state)}

  @impl true
  def terminate(_, %{check: %{name: name}}) do
    :persistent_term.erase({__MODULE__, name})
    :persistent_term.erase({__MODULE__, name, :lists})
  end

  # A newer file is read; a bad one isn't used: what we have is better.
  defp look(%{check: %{settings: settings, name: name} = check} = state) do
    now = :persistent_term.get({__MODULE__, name, :lists})
    made = if settings.lists_file == "", do: 0, else: ListsFile.built(settings.lists_file)

    if made != 0 and made != now.built do
      with {:ok, built, groups} <- ListsFile.read(settings.lists_file) do
        scrapers = Data.any_of(Names.load(check.names_path)["scrapers"])
        :persistent_term.put({__MODULE__, name, :lists}, %{built: built, groups: groups, scrapers: scrapers})
      end
    end

    # Without keys nobody is asked, so then there is nothing to download for.
    if settings.site_key != "" and settings.secret_key != "", do: Updating.in_background(settings, fn -> update_lists(name) end)
    age = lists_age(name)
    old = is_number(age) and age > @old

    if old and not state.told_old do
      Logger.warning(
        "scraper-check: the address lists are over #{@old} days old. Addresses change hands, so people get asked for nothing. " <>
          "Run ScraperCheck.update_lists() every week, or set auto_update."
      )
    end

    %{state | told_old: old}
  end
end
