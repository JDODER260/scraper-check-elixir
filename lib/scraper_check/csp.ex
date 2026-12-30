defmodule ScraperCheck.Csp do
  @moduledoc false
  # Letting the check's box through a site's Content-Security-Policy, on the check page only. A policy is [{name, values}].

  def read(policy) do
    for(part <- String.split(policy, ";"), [name | values] <- [String.split(part)], do: {String.downcase(name), values}) |> Enum.uniq_by(&elem(&1, 0))
  end

  @doc """
  The same policy, with the provider's scripts and frames let in.

  A policy without script-src (or frame-src) goes by a broader one, so that is copied first: a script-src with nothing but the provider in it would shut
  the site's own scripts out.
  """
  def with_check(policy, hosts) do
    for names <- [~w(script-src default-src), ~w(frame-src child-src default-src), ~w(script-src-elem)], reduce: policy do
      changed ->
        # If there is none, nothing is shut out, so there is nothing to let in.
        case Enum.find_value(names, &List.keyfind(policy, &1, 0)) do
          nil -> changed
          {_, values} -> List.keystore(changed, hd(names), 0, {hd(names), Enum.uniq(List.delete(values, "'none'") ++ hosts)})
        end
    end
  end

  @doc "The same for a header as it is sent. It may hold several policies, with commas between them."
  def header_with_check(value, hosts) do
    value
    |> String.split(",")
    |> Enum.reject(&(String.trim(&1) == ""))
    |> Enum.map_join(", ", fn one ->
      one |> read() |> with_check(hosts) |> Enum.map_join("; ", fn {name, values} -> Enum.join([name | values], " ") end)
    end)
  end
end
