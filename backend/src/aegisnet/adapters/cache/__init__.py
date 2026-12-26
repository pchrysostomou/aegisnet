"""Redis access: the client, the fixed-window rate limiter and the used sign-in challenges.

No session is kept here: a session is over when PostgreSQL says so (ADR-042).

Nothing here caches a response; the brief cache is content-addressed inside the Perplexity
client, which is where the key that identifies an answer is computed."""
