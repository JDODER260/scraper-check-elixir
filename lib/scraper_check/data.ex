defmodule ScraperCheck.Data do
  @moduledoc false
  # What comes along in priv/data, the same in every language's version.

  @folder Path.expand("../../priv/data", __DIR__)
  @files for name <- ~w(names networks providers rules sources words), into: %{}, do: {name, Path.join(@folder, name <> ".json")}
  for {_, path} <- @files, do: @external_resource(path)
  @external_resource Path.join(@folder, "human.css")

  @all Map.new(@files, fn {name, path} -> {name, JSON.decode!(File.read!(path))} end)
  @css File.read!(Path.join(@folder, "human.css"))
  # Read by position: never in another order.
  @groups @all["networks"]["groups"]

  def get(name), do: Map.fetch!(@all, name)
  def css, do: @css
  def groups, do: @groups
  def rule(name), do: Map.fetch!(@all["rules"], name)

  @doc "A rule that is a pattern. Made once: a finished pattern can't be kept in a module."
  def pattern(name) do
    key = {__MODULE__, name}

    with nil <- :persistent_term.get(key, nil) do
      made = Regex.compile!(rule(name), "i")
      :persistent_term.put(key, made)
      made
    end
  end

  @doc "Finds any of these pieces of text. nil for no names."
  def any_of(names) do
    case Enum.reject(names, &(&1 == "")) do
      [] -> nil
      names -> Regex.compile!(Enum.map_join(names, "|", &Regex.escape/1), "i")
    end
  end
end
