#!/system/bin/sh
play_clear() {
  _clean_ipt_chain iptables mangle PDM_PLAY || :
  _clean_ipt_chain iptables filter PDM_PLAY_QUIC || :
}
