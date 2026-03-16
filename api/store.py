# In-memory store — swap for a database later without touching any other file.

bundles: dict[str, dict] = {}   # username -> serialized PublicBundle (permanent)
messages: dict[str, list] = {}  # username -> list of encrypted envelopes (ephemeral, deleted on read)
