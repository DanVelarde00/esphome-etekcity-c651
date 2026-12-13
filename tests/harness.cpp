#include <iostream>
#include <sstream>
#include "../efsc651.h"
static efs::Bytes unhex(const std::string &h) { efs::Bytes b; for (size_t i = 0; i + 1 < h.size(); i += 2) b.push_back((uint8_t) std::stoul(h.substr(i, 2), nullptr, 16)); return b; }
int main() {
  std::string line;
  while (std::getline(std::cin, line)) {
    std::istringstream ss(line); std::string cmd; ss >> cmd;
    if (cmd == "MAC") { std::string m; ss >> m; std::cout << (efs::set_mac(m.c_str()) ? "OK" : "ERR") << "\n"; }
    else if (cmd == "START") { uint32_t ts; int tz; ss >> ts >> tz; std::cout << "TX " << efs::hex(efs::start_session(ts, (uint8_t) tz)) << "\n"; }
    else if (cmd == "KX") { int seq; uint32_t ts; int tz, d, e, f; ss >> seq >> ts >> tz >> d >> e >> f;
      std::cout << "TX " << efs::hex(efs::build_key_exchange(seq, efs::session().rmac, ts, tz, d, e, f)) << "\n"; }
    else if (cmd == "KEY") { uint32_t sh; ss >> sh; uint8_t k[16]; efs::derive_key(sh, efs::session().rmac, k); std::cout << "KEY " << efs::hex(k, 16) << "\n"; }
    else if (cmd == "TZ") { long t; ss >> t; std::cout << "TZB " << (int) efs::tz_byte((time_t) t) << "\n"; }
    else if (cmd == "PENDING") { std::cout << "PENDING " << efs::take_pending() << "\n"; }
    else if (cmd == "IMP") { std::string h; ss >> h; auto b = unhex(h); std::cout << "IMP " << efs::decode_impedance(b) << "\n"; }
    else if (cmd == "RX") { std::string h; ss >> h; auto b = unhex(h); efs::Output o; efs::on_notify(b.data(), b.size(), o);
      for (auto &f : o.to_send) std::cout << "TX " << efs::hex(f) << "\n";
      for (auto &l : o.log) std::cout << "LOG " << l << "\n";
      if (o.stepped_off_kg > 0) std::cout << "STEPOFF " << o.stepped_off_kg << "\n";
      if (o.have_result) std::cout << "RESULT " << o.kg << " " << o.ohms << " " << efs::hex(o.plaintext) << "\n"; }
    std::cout << "END" << std::endl;
  }
}
