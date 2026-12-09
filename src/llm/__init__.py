"""Model gateway: LiteLLM routing, budget guardrails, and the deterministic offline provider.

LiteLLM's import-time defaults are pinned here, before any submodule can import it:

* ``LITELLM_MODE`` defaults to ``DEV``, which makes ``import litellm`` call ``load_dotenv()`` and copy
  the whole ``.env`` (approval signing key included) into ``os.environ`` of every process that
  imports it. Settings already read ``.env`` deliberately; LiteLLM must not.
* ``LITELLM_LOCAL_MODEL_COST_MAP`` stops it fetching a price map from the network at import.
"""

import os

os.environ.setdefault("LITELLM_MODE", "PRODUCTION")
os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")
