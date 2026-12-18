# 3mac-build-runner

Public build runner for the 3mac Android apps.

The app source stays private in `atta23538210/3mac`. Each workflow checks that
repository out with a read-only deploy key (stored as the `SOURCE_DEPLOY_KEY`
Actions secret) and builds the four release APKs on a standard GitHub-hosted
runner. No application code is stored here.

Why this repo exists: GitHub Free includes $12/month of compute for private
repositories. Once that is used, private-repo workflows are blocked unless a
payment method is on file. Standard runners in public repositories are free.
