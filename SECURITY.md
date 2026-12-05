# Security policy

FreeBV_SRV stores files that strangers upload and serves them to other people,
so security problems are treated as the most urgent kind of bug.

## Reporting a problem

Please **do not open a public issue**. Use GitHub's private reporting instead:
go to the repository's **Security** tab and choose **Report a vulnerability**.

Include what you found, how to reproduce it and which version or commit you
tested. You will get a reply within a week.

## What happens next

1. We confirm the problem and agree on a fix with you.
2. A fixed release is published.
3. The problem is disclosed in a GitHub security advisory, crediting you
   unless you prefer not to be named. We aim to disclose within 90 days of the
   report, sooner once a fix is out.

## Supported versions

Until 1.0, only the latest release gets security fixes.

## Scope

In scope: the `freebv-srv` server, the `freebv-api` and `freebv-client` crates,
release binaries and the Docker image. Problems in a specific server's
configuration or hosting belong to that server's operator.
