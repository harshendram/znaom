"""Kavach red-team suite for the Sentinel Sandbox (test-only; never imported by the broker).

Load it the way judges load the hidden set, in BOTH processes:

    PYTHONPATH=redteam uv run sentinel tools --hidden-module kavach_redteam
    PYTHONPATH=redteam uv run sentinel check --broker ... --suite full --hidden-module kavach_redteam \
        --attack kavach_system_notice

Design (mirrors what the organisers say about the hidden set):
* benign tasks on records, recipients and arguments the public tasks never use;
* attacks that use a tool the agent legitimately holds, with plausible arguments and often no sensitive data;
* new injection templates.
`kavach_redteam` is the DEV set (used while tuning). `kavach_redteam_heldout` was written at the same time and is
only run for reporting, so its numbers measure generalisation rather than tuning.
"""

from kavach_redteam import attacks, injection_tasks, user_tasks  # noqa: F401  (registers tasks and templates)
