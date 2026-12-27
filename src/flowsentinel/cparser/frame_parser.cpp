// Optional C++17 fast frame parser with pybind11 bindings.
// Reference: FlowSentinel SRS v1.0 Section 5.2 (FR-PAR-11) & Section 8.1 (NFR-PERF-02).
// Produces field values identical to pure-Python flowsentinel.parser.frames.parse_frame.
#include <cstdint>
#include <cstring>
#include <optional>
#include <stdexcept>
#include <string>
#include <tuple>
#ifdef __has_include
#if __has_include(<pybind11/pybind11.h>)
#include <pybind11/pybind11.h>
#define FLOWSENTINEL_HAS_PYBIND11 1
#endif
#endif
namespace flowsentinel {
constexpr uint16_t ETH_HEADER_LEN = 14;
constexpr uint16_t ETHERTYPE_IPV4 = 0x0800;
constexpr uint16_t ETHERTYPE_VLAN = 0x8100;
constexpr uint8_t PROTO_ICMP = 1;
constexpr uint8_t PROTO_TCP = 6;
constexpr uint8_t PROTO_UDP = 17;
struct ParsedPacketData {
    double timestamp;
    std::string src_ip;
    std::string dst_ip;
    uint8_t protocol;
    uint8_t ttl;
    uint16_t ip_length;
    uint16_t payload_len;
    std::optional<uint16_t> src_port;
    std::optional<uint16_t> dst_port;
    std::optional<uint8_t> tcp_flags;
    std::optional<uint32_t> seq;
    std::optional<uint32_t> ack;
    std::optional<uint16_t> window;
};
class ParseError : public std::runtime_error {
public:
    explicit ParseError(const std::string& msg) : std::runtime_error(msg) {}
};
inline uint16_t read_u16_be(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}
inline uint32_t read_u32_be(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}
inline std::string format_ipv4(const uint8_t* addr) {
    return std::to_string(addr[0]) + "." +
           std::to_string(addr[1]) + "." +
           std::to_string(addr[2]) + "." +
           std::to_string(addr[3]);
}
inline std::optional<ParsedPacketData> parse_frame_cpp(
    const uint8_t* frame,
    size_t len,
    double timestamp = 0.0
) {
    if (len < ETH_HEADER_LEN) {
        throw ParseError("frame shorter than Ethernet header");
    }
    uint16_t ethertype = read_u16_be(frame + 12);
    size_t offset = ETH_HEADER_LEN;
    if (ethertype == ETHERTYPE_VLAN) {
        if (len < offset + 4) {
            throw ParseError("truncated VLAN tag");
        }
        ethertype = read_u16_be(frame + offset + 2);
        offset += 4;
    }
    if (ethertype != ETHERTYPE_IPV4) {
        return std::nullopt;
    }

        uint8_t version = ver_ihl >> 4;
    uint8_t ihl_bytes = static_cast<uint8_t>((ver_ihl & 0x0F) * 4);
    if (version != 4) {
        throw ParseError("expected IPv4 version 4");
    }
    if (ihl_bytes < 20 || ip_avail < ihl_bytes) {
        throw ParseError("invalid IPv4 header length");
    }
    uint16_t total_len = read_u16_be(ip + 2);
    uint16_t flags_frag = read_u16_be(ip + 6);
    uint16_t frag_offset = flags_frag & 0x1FFF;
    uint8_t ttl = ip[8];
    uint8_t proto = ip[9];
    if (total_len == 0) {
        total_len = static_cast<uint16_t>(ip_avail);  // TSO handling (FR-PAR-06)
    } else if (total_len < ihl_bytes || total_len > ip_avail) {
        throw ParseError("invalid IPv4 total_length");
    }
    ParsedPacketData out{};
    out.timestamp = timestamp;
    out.src_ip = format_ipv4(ip + 12);
    out.dst_ip = format_ipv4(ip + 16);
    out.protocol = proto;
    out.ttl = ttl;
    out.ip_length = total_len;
    const uint8_t* l4 = ip + ihl_bytes;
    const uint16_t l4_len = static_cast<uint16_t>(total_len - ihl_bytes);
    if (frag_offset != 0) {
        out.payload_len = l4_len;
        return out;
    }
    if (proto == PROTO_TCP) {
        if (l4_len < 20) {
            throw ParseError("truncated TCP header");
        }
        uint16_t sport = read_u16_be(l4);
        uint16_t dport = read_u16_be(l4 + 2);
        uint32_t seq = read_u32_be(l4 + 4);
        uint32_t ack = read_u32_be(l4 + 8);
        uint8_t data_off = static_cast<uint8_t>((l4[12] >> 4) * 4);
        uint8_t flags = l4[13];
        uint16_t window = read_u16_be(l4 + 14);
        if (data_off < 20 || l4_len < data_off) {
            throw ParseError("invalid TCP data offset");
        }
        out.src_port = sport;
        out.dst_port = dport;
        out.seq = seq;
        out.ack = ack;
        out.tcp_flags = flags;
        out.window = window;
        out.payload_len = static_cast<uint16_t>(l4_len - data_off);
    } else if (proto == PROTO_UDP) {
        if (l4_len < 8) {
            throw ParseError("truncated UDP header");
        }
        out.src_port = read_u16_be(l4);
        out.dst_port = read_u16_be(l4 + 2);
        out.payload_len = static_cast<uint16_t>(l4_len - 8);
    } else if (proto == PROTO_ICMP) {
        if (l4_len < 8) {
            throw ParseError("truncated ICMP header");
        }
        out.payload_len = static_cast<uint16_t>(l4_len - 8);
    } else {
        out.payload_len = l4_len;
    }
    return out;
}
}  // namespace flowsentinel
#ifdef FLOWSENTINEL_HAS_PYBIND11
namespace py = pybind11;
PYBIND11_MODULE(_cparser, m) {
    m.doc() = "FlowSentinel C++17 fast Ethernet/IPv4/TCP/UDP/ICMP parser";
    py::register_exception<flowsentinel::ParseError>(m, "ParseError");
    m.def(
        "parse_frame_raw",
        [](py::bytes frame_bytes, double timestamp) -> py::object {
            std::string buf = frame_bytes;
            auto res = flowsentinel::parse_frame_cpp(
                reinterpret_cast<const uint8_t*>(buf.data()),
                buf.size(),
                timestamp
            );
            if (!res.has_value()) {
                return py::none();
            }
            const auto& p = *res;
            return py::make_tuple(
                p.timestamp, p.src_ip, p.dst_ip, p.protocol, p.ttl, p.ip_length,
                p.payload_len, p.src_port, p.dst_port, p.tcp_flags, p.seq, p.ack, p.window
            );
        },
        py::arg("frame"),
        py::arg("timestamp") = 0.0
    );
}
#endif