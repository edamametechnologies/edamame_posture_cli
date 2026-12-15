# Sourced by the workflows, never run on its own.
#
# WORKAROUND until edamame-services PR #1949 is deployed to prod, then remove
# it. On a later score report the Hub deletes this runner's access-control
# rows and puts them back, and the allow-list trigger drops the runner IP from
# the GitHub allow list for the ~8 s between the two stream records (org audit
# log: an ip_allow_list_entry.destroy 1-2 s before each 403, runs 36184801232
# attempts 1-3, 2026-09-25/26). The setup's wait cannot cover a gap that opens
# after it returned, so the git traffic of a job (a clone, and cargo's git
# dependencies, authenticated through the insteadOf rewrite and so behind the
# allow list) retries, only on GitHub's allow-list 403 and for two minutes at
# most. Any other error fails at once.
allow_list_retry() {
  local out attempt
  for attempt in 1 2 3 4 5 6 7 8 9 10 11 12; do
    if out=$("$@" 2>&1); then
      printf '%s\n' "$out"
      return 0
    fi
    printf '%s\n' "$out"
    if ! printf '%s' "$out" | grep -q -E "IP allow list|returned error: 403|status code: 403"; then
      return 1
    fi
    echo "::warning::GitHub IP allow list refused this runner (attempt $attempt/12), retrying in 10 s: Hub allow-list gap, see edamame-services PR #1949"
    sleep 10
  done
  return 1
}
