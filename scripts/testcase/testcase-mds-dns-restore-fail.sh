export KUBERNETES_SERVICE_HOST=kubernetes.default.svc
export KUBERNETES_SERVICE_PORT=443
export ENABLE_CALICO_NETWORK_POLICY=false
export ENABLE_CILIUM_PLUGIN=true
export CNI_SPEC_TEMPLATE='{}'

function before_test() {
  TEST_LOG_START=$(wc -l <test.log)

  # shellcheck disable=SC2329
  function curl() {
    # shellcheck disable=SC2317
    echo '{"object":{"metadata":{"labels":{"cloud.google.com/gke-dpv2-unified-cni":"true"}},"spec":{"podCIDR":"10.52.1.0/24"}}}'
  }
  export -f curl

  # shellcheck disable=SC2329
  function iptables() {
    # shellcheck disable=SC2317
    [[ "$*" == "-w -t mangle -C PREROUTING -d 169.254.169.254/32 -j DROP" ]]
  }
  export -f iptables

  # shellcheck disable=SC2329
  function iptables-restore() {
    # shellcheck disable=SC2317
    cat >/dev/null
    return 1
  }
  export -f iptables-restore
}

function verify() {
  unset -f iptables-restore
  local -a lines=()
  mapfile -s "${TEST_LOG_START}" -t lines <test.log
  if ! printf '%s\n' "${lines[@]}" | grep -qF "WARNING: could not allow DNS to metadata server; continuing"; then
    echo "Expected warning message in test.log for ${CNI_SPEC_NAME}"
    return 1
  fi
}
