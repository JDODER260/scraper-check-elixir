defmodule ScraperCheck.Passes do
  @moduledoc false
  # Remembering who passed: a signed cookie. v1.id.until.signature, the same in every language's version.

  @cookie "scraper_check_pass"

  def cookie, do: @cookie

  def signature(secret, text) do
    :hmac |> :crypto.mac(:sha256, :crypto.hash(:sha256, "scraper-check pass v1:" <> secret), text) |> Base.encode16(case: :lower)
  end

  def make(secret, until) do
    text = "v1.#{Base.encode16(:crypto.strong_rand_bytes(8), case: :lower)}.#{trunc(until)}"
    text <> "." <> signature(secret, text)
  end

  @doc "What tells this pass from others, or nil for one that is no good or has run out."
  def read(secret, cookie, now) do
    with true <- secret != "" and is_binary(cookie),
         [_, text, id, until, signed] <- Regex.run(~r/\A(v1\.([0-9a-f]{16})\.([0-9]{1,12}))\.([0-9a-f]{64})\z/, cookie),
         true <- Plug.Crypto.secure_compare(signature(secret, text), signed),
         true <- now < String.to_integer(until) do
      id
    else
      _ -> nil
    end
  end

  def header(value, seconds, https) do
    "#{@cookie}=#{value}; Path=/; Max-Age=#{trunc(seconds)}; HttpOnly; SameSite=Lax#{if https, do: "; Secure"}"
  end
end
