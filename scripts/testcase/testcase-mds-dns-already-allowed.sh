export KUBERNETES_SERVICE_HOST=kubernetes.default.svc
export KUBERNETES_SERVICE_PORT=443
export ENABLE_CALICO_NETWORK_POLICY=false
export ENABLE_CILIUM_PLUGIN=true
export CNI_SPEC_TEMPLATE='{}'

function before_test() {
  rm -f "/host/etc/cni/net.d/${CNI_SPEC_NAME}.restore.log"

  # shellcheck disable=SC2329
  function curl() {
    # shellcheck disable=SC2317
    echo '{"object":{"metadata":{"labels":{"cloud.google.com/gke-dpv2-unified-cni":"true"}},"spec":{"podCIDR":"10.52.1.0/24"}}}'
  }
  export -f curl

  # shellcheck disable=SC2329
  function iptables() {
    # shellcheck disable=SC2317
    case "$*" in
      "-w -t mangle -C PREROUTING -d 169.254.169.254/32 -j DROP" | \
      "-w -t mangle -C PREROUTING -d 169.254.169.254/32 -j GCP-MDS")
        return 0
        ;;
      *)
        return 1
        ;;
    esac
  }
  export -f iptables

  # shellcheck disable=SC2329
  function iptables-restore() {
    # shellcheck disable=SC2317
    echo "ARGS: $*" >"/host/etc/cni/net.d/${CNI_SPEC_NAME}.restore.log"
  }
  export -f iptables-restore
}

function verify() {
  unset -f iptables-restore
  local log_file="/host/etc/cni/net.d/${CNI_SPEC_NAME}.restore.log"
  if [[ -f "${log_file}" ]]; then
    echo "Expected iptables-restore not to be called, got:"
    cat "${log_file}"
    rm -f "${log_file}"
    return 1
  fi
}
