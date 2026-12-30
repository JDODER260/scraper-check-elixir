defmodule ScraperCheck.MixProject do
  use Mix.Project

  @version "0.1.0"
  @source "https://github.com/JDODER260/scraper-check-elixir"

  def project do
    [
      app: :scraper_check,
      version: @version,
      elixir: "~> 1.18",
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      name: "scraper_check",
      description: "An \"Are you human?\" page for the visitors who look like scrapers and AI crawlers, and only for them. For any Plug site.",
      package: [
        licenses: ["MIT"],
        links: %{"GitHub" => @source, "The rules" => "https://jdoder260.github.io/django-scraper-check/"},
        files: ~w(lib priv mix.exs README.md CHANGELOG.md LICENSE DISCLAIMER.md)
      ],
      source_url: @source,
      docs: [main: "readme", extras: ["README.md", "CHANGELOG.md", "DISCLAIMER.md"], source_ref: "v#{@version}"]
    ]
  end

  def application, do: [extra_applications: [:crypto, :inets, :logger, :public_key, :ssl]]

  defp deps do
    [
      {:plug, "~> 1.15"},
      {:redix, "~> 1.5", optional: true},
      {:ex_doc, "~> 0.38", only: :dev, runtime: false}
    ]
  end
end
