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
    [[ "$*" == "-w -t mangle -C PREROUTING -d 169.254.169.254/32 -j DROP" ]]
  }
  export -f iptables

  # shellcheck disable=SC2329
  function iptables-restore() {
    # shellcheck disable=SC2317
    {
      echo "ARGS: $*"
      cat
    } >"/host/etc/cni/net.d/${CNI_SPEC_NAME}.restore.log"
  }
  export -f iptables-restore
}

function verify() {
  unset -f iptables-restore
  local log_file="/host/etc/cni/net.d/${CNI_SPEC_NAME}.restore.log"
  local actual=""
  [[ -f "${log_file}" ]] && actual=$(cat "${log_file}")
  rm -f "${log_file}"

  local expected
  expected='ARGS: -w --noflush
*mangle
:GCP-MDS - [0:0]
-F GCP-MDS
-A GCP-MDS -p udp --dport 53 -j RETURN
-A GCP-MDS -p tcp --dport 53 -j RETURN
-A GCP-MDS -j DROP
-D PREROUTING -d 169.254.169.254/32 -j DROP
-A PREROUTING -d 169.254.169.254/32 -j GCP-MDS
COMMIT'

  if [[ "${actual}" != "${expected}" ]]; then
    echo "Expected iptables-restore invocation:"
    echo "${expected}"
    echo "but actual was:"
    echo "${actual}"
    return 1
  fi
}
