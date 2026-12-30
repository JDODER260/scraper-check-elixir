defmodule ScraperCheck.Page do
  @moduledoc """
  Everything the "Are you human?" page needs. Nothing in it is escaped yet: a template of your own must do that, as HEEx does by itself.

    * `action` - where the form posts to
    * `style` - the address of the style sheet
    * `next`, `why` - the page they wanted, and the reason; the form sends both along
    * `failed` - they tried, and it didn't work
    * `site_key`, and `provider` with its `"script"`, `"css_class"` and `"field"`
    * `contact` - nil, or its `href` and `text`. The text is empty for a page: the words have one for that
    * `lang`, and `words`: the texts of the page, by name
    * `nonce` - for a Content-Security-Policy that goes by them
  """

  alias ScraperCheck.Data

  defstruct [:action, :style, :next, :why, :failed, :site_key, :provider, :contact, :lang, :words, :nonce]

  @doc false
  # Where to go on to: a path on this site, or "/". Never another site.
  def next_path(text), do: if(text =~ ~r/\A\/(?![\/\\])[^\\\x00-\x1f\x7f]*\z/, do: text, else: "/")

  @doc false
  # The best of our languages for an Accept-Language header.
  def language(accept) do
    ours = Data.get("words") |> Map.keys() |> Map.new(&{String.downcase(&1), &1}) |> Map.put("pt", "pt-BR")

    {best, _} =
      for piece <- accept |> String.slice(0, 1000) |> String.downcase() |> String.split(","), reduce: {"en", 0.0} do
        {_, how_much} = best ->
          [tag | q] = piece |> String.trim() |> String.split(";", parts: 2)
          worth = worth(q)
          found = ours[tag] || ours[hd(String.split(tag, "-"))]
          if found && worth > how_much, do: {found, worth}, else: best
      end

    best
  end

  defp worth(q) when q in [[], [""]], do: 1.0

  defp worth([q]) do
    case Regex.run(~r/\A\s*q\s*=\s*([01](?:\.\d{0,3})?)\s*\z/, q) do
      [_, number] -> number |> Float.parse() |> elem(0)
      _ -> 0.0
    end
  end

  @doc false
  def contact(given) do
    said = String.trim(given)
    plain = String.replace(said, ~r/\A(mailto|tel):/, "")

    cond do
      said =~ ~r/\A(\/(?!\/)\S*|https?:\/\/\S+)\z/ -> %{href: said, text: ""}
      plain =~ ~r/\A[^@\s\/:?]+@[^@\s\/:?]+\z/ -> %{href: "mailto:" <> plain, text: plain}
      plain =~ ~r/\A\+?[\d\s().-]{5,}\z/ -> %{href: "tel:" <> String.replace(plain, ~r/[^\d+]/, ""), text: plain}
      true -> nil
    end
  end

  @doc "The built-in page."
  def html(%__MODULE__{} = page) do
    word = fn name -> safe(page.words[name]) end
    nonce = if page.nonce in [nil, ""], do: "", else: ~s( nonce="#{safe(page.nonce)}")
    failed = if page.failed, do: ~s(\n  <p class="error" role="alert">#{word.("failed")}</p>), else: ""

    contact =
      if link = page.contact do
        ~s(\n  <p>#{word.("cant")} <a href="#{safe(link.href)}">#{if link.text == "", do: word.("contact"), else: safe(link.text)}</a></p>)
      end

    """
    <!doctype html>
    <html lang="#{safe(page.lang)}">
    <head>
      <meta charset="utf-8">
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>#{word.("title")}</title>
      <link rel="stylesheet" href="#{safe(page.style)}">
      <script src="#{safe(page.provider["script"])}"#{nonce} async defer></script>
    </head>
    <body>
    <main>
      <h1>#{word.("title")}</h1>
      <p>#{word.("intro")}</p>#{failed}
      <form method="post" action="#{safe(page.action)}">
        <input type="hidden" name="next" value="#{safe(page.next)}">
        <input type="hidden" name="why" value="#{safe(page.why)}">
        <div class="#{safe(page.provider["css_class"])}" data-sitekey="#{safe(page.site_key)}"></div>
        <button type="submit">#{word.("continue")}</button>
      </form>
      <noscript><p>#{word.("noscript")}</p></noscript>
      <p class="small">#{word.("cookies")}</p>#{contact}
    </main>
    </body>
    </html>
    """
  end

  defp safe(text), do: Plug.HTML.html_escape(text)
end
