/*
 * c-shark.c - the command-line packet predator
 * a terminal-based packet sniffer using libpcap
 * handles ethernet, ipv4, ipv6, tcp, udp, icmp, icmpv6, arp protocols
 * 
 * usage: sudo ./c-shark
 * 
 * author: LAZY Corp Cybersecurity Division
 * note: all comments are in lowercase without periods as per specs
 */

// add required system headers first
#define _DEFAULT_SOURCE
#define _BSD_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <ctype.h>
#include <time.h>
#include <errno.h>

// network headers
#include <pcap.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <netinet/icmp6.h>
#include <net/if_arp.h>
#include <arpa/inet.h>

#define MAX_PACKETS 10000
#define SNAP_LEN 65535
#define PROMISCUOUS 1
#define TIMEOUT_MS 1000

// define types if not available
#ifndef u_char
typedef unsigned char u_char;
#endif
#ifndef u_int
typedef unsigned int u_int;
#endif
#ifndef u_short
typedef unsigned short u_short;
#endif

// global variables for signal handling and packet storage
static pcap_t *global_handle = NULL;
static int capture_active = 0;
static int packet_count = 0;

// packet storage structure
typedef struct {
    struct timeval timestamp;
    uint32_t length;
    uint32_t caplen;
    uint8_t *data;
    int protocol_info;
} stored_packet_t;

static stored_packet_t stored_packets[MAX_PACKETS];
static int stored_count = 0;

// protocol constants
enum {
    PROTO_UNKNOWN = 0,
    PROTO_ICMP = 1,
    PROTO_TCP = 6,
    PROTO_UDP = 17,
    PROTO_ICMPV6 = 58,
    PROTO_ARP = 2054  // 0x0806
};

// function declarations
void inspect_last_session(void);

// signal handler for ctrl+c - stops capture but doesn't exit
void sigint_handler(int sig) {
    (void)sig;
    if (capture_active) {
        printf("\n[c-shark] capture stopped by user\n\n");
        capture_active = 0;
        if (global_handle) {
            pcap_breakloop(global_handle);
        }
        // flush stdin after breaking capture so menu is clean
        int c;
        while ((c = getchar()) != '\n' && c != EOF); // flush to EOF if needed
    }
}


// signal handler for ctrl+d - exits application cleanly
void sigterm_handler(int sig) {
    (void)sig; // suppress unused parameter warning
    printf("\n[c-shark] exiting...\n");
    if (global_handle) {
        pcap_close(global_handle);
    }

    // cleanup stored packets
    for (int i = 0; i < stored_count; i++) {
        if (stored_packets[i].data) {
            free(stored_packets[i].data);
        }
    }
    exit(0);
}

// setup signal handlers
void setup_signals(void) {
    signal(SIGINT, sigint_handler);
    signal(SIGTERM, sigterm_handler);

    // handle ctrl+d (eof) by reading from stdin in non-blocking way
    struct sigaction sa;
    sa.sa_handler = sigterm_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGQUIT, &sa, NULL);
}

// clear stored packets from previous session
void clear_stored_packets(void) {
    for (int i = 0; i < stored_count; i++) {
        if (stored_packets[i].data) {
            free(stored_packets[i].data);
            stored_packets[i].data = NULL;
        }
    }
    stored_count = 0;
}

// store packet for later inspection
void store_packet(const struct pcap_pkthdr *header, const u_char *packet) {
    if (stored_count >= MAX_PACKETS) {
        return;  // buffer full
    }

    stored_packets[stored_count].timestamp = header->ts;
    stored_packets[stored_count].length = header->len;
    stored_packets[stored_count].caplen = header->caplen;

    // allocate and copy packet data
    stored_packets[stored_count].data = malloc(header->caplen);
    if (stored_packets[stored_count].data) {
        memcpy(stored_packets[stored_count].data, packet, header->caplen);
        stored_count++;
    }
}

/* ############## LLM Generated Code Begins ############## */
// print hex dump of data
void print_hex_dump(const u_char *data, int len, int max_bytes) {
    int bytes_to_print = (len < max_bytes) ? len : max_bytes;

    for (int i = 0; i < bytes_to_print; i += 16) {
        // print offset
        printf("%04x ", i);

        // print hex bytes
        for (int j = 0; j < 16; j++) {
            if (i + j < bytes_to_print) {
                printf("%02x ", data[i + j]);
            } else {
                printf("   ");
            }
        }

        // print ascii representation
        for (int j = 0; j < 16 && i + j < bytes_to_print; j++) {
            char c = data[i + j];
            printf("%c", isprint(c) ? c : '.');
        }
        printf("\n");
    }

    if (len > max_bytes) {
        printf("<truncated>\n");
    }
}

// get port name for common ports
const char* get_port_name(uint16_t port) {
    switch (port) {
        case 80: return "HTTP";
        case 443: return "HTTPS";
        case 53: return "DNS";
        case 21: return "FTP";
        case 22: return "SSH";
        case 23: return "TELNET";
        case 25: return "SMTP";
        case 110: return "POP3";
        case 143: return "IMAP";
        case 993: return "IMAPS";
        case 995: return "POP3S";
        case 5353: return "mDNS";
        case 67: return "DHCP-Server";
        case 68: return "DHCP-Client";
        case 546: return "DHCPv6-Client";
        case 547: return "DHCPv6-Server";
        default: return NULL;
    }
}

// format port with name if known
void format_port(char *buffer, size_t size, uint16_t port) {
    const char *name = get_port_name(port);
    if (name) {
        snprintf(buffer, size, "%d (%s)", port, name);
    } else {
        snprintf(buffer, size, "%d", port);
    }
}

// decode tcp flags
void decode_tcp_flags(uint8_t flags, char *buffer, size_t size) {
    (void)size; // suppress unused parameter warning
    buffer[0] = '\0';
    int first = 1;

    if (flags & 0x01) { // FIN
        if (!first) strcat(buffer, ",");
        strcat(buffer, "FIN");
        first = 0;
    }
    if (flags & 0x02) { // SYN
        if (!first) strcat(buffer, ",");
        strcat(buffer, "SYN");
        first = 0;
    }
    if (flags & 0x04) { // RST
        if (!first) strcat(buffer, ",");
        strcat(buffer, "RST");
        first = 0;
    }
    if (flags & 0x08) { // PSH
        if (!first) strcat(buffer, ",");
        strcat(buffer, "PSH");
        first = 0;
    }
    if (flags & 0x10) { // ACK
        if (!first) strcat(buffer, ",");
        strcat(buffer, "ACK");
        first = 0;
    }
    if (flags & 0x20) { // URG
        if (!first) strcat(buffer, ",");
        strcat(buffer, "URG");
        first = 0;
    }

    if (first) {
        strcpy(buffer, "NONE");
    }
}

// identify application protocol based on ports and payload
const char* identify_app_protocol(uint16_t src_port, uint16_t dst_port, 
                                const u_char *payload, int payload_len) {
    // check common ports first
    if (src_port == 80 || dst_port == 80) return "HTTP";
    if (src_port == 443 || dst_port == 443) return "HTTPS/TLS";
    if (src_port == 53 || dst_port == 53) return "DNS";
    if (src_port == 5353 || dst_port == 5353) return "mDNS";
    if (src_port == 21 || dst_port == 21) return "FTP";
    if (src_port == 22 || dst_port == 22) return "SSH";
    if (src_port == 25 || dst_port == 25) return "SMTP";
    if ((src_port == 67 || dst_port == 67) || 
        (src_port == 68 || dst_port == 68)) return "DHCP";
    if ((src_port == 546 || dst_port == 546) || 
        (src_port == 547 || dst_port == 547)) return "DHCPv6";

    // try to identify by payload if available
    if (payload && payload_len > 0) {
        // check for http
        if (payload_len >= 3 && 
            (strncmp((char*)payload, "GET", 3) == 0 ||
             strncmp((char*)payload, "POST", 4) == 0 ||
             strncmp((char*)payload, "HTTP", 4) == 0)) {
            return "HTTP";
        }

        // check for tls/ssl handshake
        if (payload_len >= 3 && payload[0] == 0x16 && 
            payload[1] == 0x03 && (payload[2] >= 0x01 && payload[2] <= 0x04)) {
            return "HTTPS/TLS";
        }
    }

    return "Unknown";
}
/* ############## LLM Generated Code Ends ################ */

/* ############## LLM Generated Code Begins ############## */
// process and display packet
void process_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    (void)args; // suppress unused parameter warning
    if (!capture_active) return;

    packet_count++;

    // store packet for later inspection
    store_packet(header, packet);

    printf("-----------------------------------------\n");
    printf("packet #%d | timestamp: %ld.%06ld | length: %d bytes\n",
           packet_count, header->ts.tv_sec, header->ts.tv_usec, header->len);

    // parse ethernet header
    struct ether_header *eth = (struct ether_header *)packet;

    printf("l2 (ethernet): dst mac: %02x:%02x:%02x:%02x:%02x:%02x | "
           "src mac: %02x:%02x:%02x:%02x:%02x:%02x |\n",
           eth->ether_dhost[0], eth->ether_dhost[1], eth->ether_dhost[2],
           eth->ether_dhost[3], eth->ether_dhost[4], eth->ether_dhost[5],
           eth->ether_shost[0], eth->ether_shost[1], eth->ether_shost[2],
           eth->ether_shost[3], eth->ether_shost[4], eth->ether_shost[5]);

    uint16_t ethertype = ntohs(eth->ether_type);

    if (ethertype == ETHERTYPE_IP) {
        printf("ethertype: IPv4 (0x%04x)\n", ethertype);

        // parse ipv4 header
        struct iphdr *iph = (struct iphdr *)(packet + sizeof(struct ether_header));

        char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &iph->saddr, src_ip, INET_ADDRSTRLEN);
        inet_ntop(AF_INET, &iph->daddr, dst_ip, INET_ADDRSTRLEN);

        const char *protocol_name = "unknown";
        if (iph->protocol == IPPROTO_TCP) protocol_name = "TCP";
        else if (iph->protocol == IPPROTO_UDP) protocol_name = "UDP";
        else if (iph->protocol == IPPROTO_ICMP) protocol_name = "ICMP";

        printf("l3 (ipv4): src ip: %s | dst ip: %s | protocol: %s (%d) |\n",
               src_ip, dst_ip, protocol_name, iph->protocol);
        printf("ttl: %d | id: 0x%04x | total length: %d | header length: %d bytes\n",
               iph->ttl, ntohs(iph->id), ntohs(iph->tot_len), iph->ihl * 4);

        // parse layer 4
        int ip_header_len = iph->ihl * 4;
        const u_char *l4_header = packet + sizeof(struct ether_header) + ip_header_len;
        int l4_data_len = ntohs(iph->tot_len) - ip_header_len;

        if (iph->protocol == IPPROTO_TCP && l4_data_len >= (int)sizeof(struct tcphdr)) {
            struct tcphdr *tcp = (struct tcphdr *)l4_header;

            char src_port_str[32], dst_port_str[32];
            format_port(src_port_str, sizeof(src_port_str), ntohs(tcp->source));
            format_port(dst_port_str, sizeof(dst_port_str), ntohs(tcp->dest));

            char flags_str[64];
            uint8_t tcp_flags = 0;
            // extract flags from tcphdr
            if (tcp->fin) tcp_flags |= 0x01;
            if (tcp->syn) tcp_flags |= 0x02;
            if (tcp->rst) tcp_flags |= 0x04;
            if (tcp->psh) tcp_flags |= 0x08;
            if (tcp->ack) tcp_flags |= 0x10;
            if (tcp->urg) tcp_flags |= 0x20;

            decode_tcp_flags(tcp_flags, flags_str, sizeof(flags_str));

            printf("l4 (tcp): src port: %s | dst port: %s | seq: %u | ack: %u | flags: [%s]\n",
                   src_port_str, dst_port_str, ntohl(tcp->seq), ntohl(tcp->ack_seq), flags_str);
            printf("window: %d | checksum: 0x%04X | header length: %d bytes\n",
                   ntohs(tcp->window), ntohs(tcp->check), tcp->doff * 4);

            // payload analysis
            int tcp_header_len = tcp->doff * 4;
            const u_char *payload = l4_header + tcp_header_len;
            int payload_len = l4_data_len - tcp_header_len;

            if (payload_len > 0) {
                const char *app_proto = identify_app_protocol(ntohs(tcp->source), 
                                                            ntohs(tcp->dest), payload, payload_len);
                printf("l7 (payload): identified as %s on port %d/%d - %d bytes\n",
                       app_proto, ntohs(tcp->source), ntohs(tcp->dest), payload_len);

                printf("data (first 64 bytes):\n");
                print_hex_dump(payload, payload_len, 64);
            }

        } else if (iph->protocol == IPPROTO_UDP && l4_data_len >= (int)sizeof(struct udphdr)) {
            struct udphdr *udp = (struct udphdr *)l4_header;

            char src_port_str[32], dst_port_str[32];
            format_port(src_port_str, sizeof(src_port_str), ntohs(udp->source));
            format_port(dst_port_str, sizeof(dst_port_str), ntohs(udp->dest));

            printf("l4 (udp): src port: %s | dst port: %s |\n",
                   src_port_str, dst_port_str);
            printf(" | length: %d | checksum: 0x%04x\n",
                   ntohs(udp->len), ntohs(udp->check));

            // payload analysis
            const u_char *payload = l4_header + sizeof(struct udphdr);
            int payload_len = ntohs(udp->len) - sizeof(struct udphdr);

            if (payload_len > 0) {
                const char *app_proto = identify_app_protocol(ntohs(udp->source), 
                                                            ntohs(udp->dest), payload, payload_len);
                printf("l7 (payload): identified as %s on port %d - %d bytes\n",
                       app_proto, ntohs(udp->source), payload_len);

                printf("data (first 64 bytes):\n");
                print_hex_dump(payload, payload_len, 64);
            }

        } else if (iph->protocol == IPPROTO_ICMP && l4_data_len >= (int)sizeof(struct icmphdr)) {
            struct icmphdr *icmp_hdr = (struct icmphdr *)l4_header;

            const char *type_str = "unknown";
            const char *code_str = "";

            switch (icmp_hdr->type) {
                case ICMP_ECHOREPLY:
                    type_str = "echo reply";
                    break;
                case ICMP_DEST_UNREACH:
                    type_str = "destination unreachable";
                    switch (icmp_hdr->code) {
                        case ICMP_NET_UNREACH: code_str = " (network unreachable)"; break;
                        case ICMP_HOST_UNREACH: code_str = " (host unreachable)"; break;
                        case ICMP_PROT_UNREACH: code_str = " (protocol unreachable)"; break;
                        case ICMP_PORT_UNREACH: code_str = " (port unreachable)"; break;
                    }
                    break;
                case ICMP_REDIRECT:
                    type_str = "redirect";
                    break;
                case ICMP_ECHO:
                    type_str = "echo request";
                    break;
                case ICMP_TIME_EXCEEDED:
                    type_str = "time exceeded";
                    break;
                case ICMP_PARAMETERPROB:
                    type_str = "parameter problem";
                    break;
            }

            printf("l4 (icmp): type: %s (%d) | code: %d%s | checksum: 0x%04x\n",
                   type_str, icmp_hdr->type, icmp_hdr->code, code_str, 
                   ntohs(icmp_hdr->checksum));

            if (icmp_hdr->type == ICMP_ECHO || icmp_hdr->type == ICMP_ECHOREPLY) {
                printf("id: %d | sequence: %d\n",
                       ntohs(icmp_hdr->un.echo.id), ntohs(icmp_hdr->un.echo.sequence));
            }

            // payload
            int payload_len = l4_data_len - sizeof(struct icmphdr);
            if (payload_len > 0) {
                printf("l7 (payload): icmp payload - %d bytes\n", payload_len);
                printf("data (first 64 bytes):\n");
                print_hex_dump(l4_header + sizeof(struct icmphdr), payload_len, 64);
            }
        }

    } else if (ethertype == ETHERTYPE_IPV6) {
        printf("ethertype: IPv6 (0x%04x)\n", ethertype);

        // parse ipv6 header
        struct ip6_hdr *ip6h = (struct ip6_hdr *)(packet + sizeof(struct ether_header));

        char src_ip[INET6_ADDRSTRLEN], dst_ip[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &ip6h->ip6_src, src_ip, INET6_ADDRSTRLEN);
        inet_ntop(AF_INET6, &ip6h->ip6_dst, dst_ip, INET6_ADDRSTRLEN);

        const char *next_header_name = "unknown";
        if (ip6h->ip6_nxt == IPPROTO_TCP) next_header_name = "TCP";
        else if (ip6h->ip6_nxt == IPPROTO_UDP) next_header_name = "UDP";
        else if (ip6h->ip6_nxt == IPPROTO_ICMPV6) next_header_name = "ICMPv6";

        printf("l3 (ipv6): src ip: %s | dst ip: %s\n", src_ip, dst_ip);
        printf("next header: %s (%d) | hop limit: %d | traffic class: %d | "
               "flow label: 0x%05x | payload length: %d\n",
               next_header_name, ip6h->ip6_nxt, ip6h->ip6_hlim,
               (ntohl(ip6h->ip6_flow) >> 20) & 0xff,
               ntohl(ip6h->ip6_flow) & 0xfffff,
               ntohs(ip6h->ip6_plen));

        // parse layer 4 for ipv6
        const u_char *l4_header = packet + sizeof(struct ether_header) + sizeof(struct ip6_hdr);
        int l4_data_len = ntohs(ip6h->ip6_plen);

        if (ip6h->ip6_nxt == IPPROTO_TCP && l4_data_len >= (int)sizeof(struct tcphdr)) {
            struct tcphdr *tcp = (struct tcphdr *)l4_header;

            char src_port_str[32], dst_port_str[32];
            format_port(src_port_str, sizeof(src_port_str), ntohs(tcp->source));
            format_port(dst_port_str, sizeof(dst_port_str), ntohs(tcp->dest));

            char flags_str[64];
            uint8_t tcp_flags = 0;
            if (tcp->fin) tcp_flags |= 0x01;
            if (tcp->syn) tcp_flags |= 0x02;
            if (tcp->rst) tcp_flags |= 0x04;
            if (tcp->psh) tcp_flags |= 0x08;
            if (tcp->ack) tcp_flags |= 0x10;
            if (tcp->urg) tcp_flags |= 0x20;

            decode_tcp_flags(tcp_flags, flags_str, sizeof(flags_str));

            printf("l4 (tcp): src port: %s | dst port: %s | seq: %u | ack: %u | flags: [%s]\n",
                   src_port_str, dst_port_str, ntohl(tcp->seq), ntohl(tcp->ack_seq), flags_str);
            printf("window: %d | checksum: 0x%04X | header length: %d bytes\n",
                   ntohs(tcp->window), ntohs(tcp->check), tcp->doff * 4);

        } else if (ip6h->ip6_nxt == IPPROTO_UDP && l4_data_len >= (int)sizeof(struct udphdr)) {
            struct udphdr *udp = (struct udphdr *)l4_header;

            char src_port_str[32], dst_port_str[32];
            format_port(src_port_str, sizeof(src_port_str), ntohs(udp->source));
            format_port(dst_port_str, sizeof(dst_port_str), ntohs(udp->dest));

            printf("l4 (udp): src port: %s | dst port: %s | length: %d | checksum: 0x%04x\n",
                   src_port_str, dst_port_str, ntohs(udp->len), ntohs(udp->check));

        } else if (ip6h->ip6_nxt == IPPROTO_ICMPV6 && l4_data_len >= (int)sizeof(struct icmp6_hdr)) {
            struct icmp6_hdr *icmp6 = (struct icmp6_hdr *)l4_header;

            const char *type_str = "unknown";
            switch (icmp6->icmp6_type) {
                case ICMP6_DST_UNREACH: type_str = "destination unreachable"; break;
                case ICMP6_PACKET_TOO_BIG: type_str = "packet too big"; break;
                case ICMP6_TIME_EXCEEDED: type_str = "time exceeded"; break;
                case ICMP6_PARAM_PROB: type_str = "parameter problem"; break;
                case ICMP6_ECHO_REQUEST: type_str = "echo request"; break;
                case ICMP6_ECHO_REPLY: type_str = "echo reply"; break;
            }

            printf("l4 (icmpv6): type: %s (%d) | code: %d | checksum: 0x%04x\n",
                   type_str, icmp6->icmp6_type, icmp6->icmp6_code, ntohs(icmp6->icmp6_cksum));
        }

    } else if (ethertype == ETHERTYPE_ARP) {
        printf("ethertype: ARP (0x%04x)\n", ethertype);

        // parse arp header
        struct arphdr *arp = (struct arphdr *)(packet + sizeof(struct ether_header));

        const char *op_str = "unknown";
        uint16_t op = ntohs(arp->ar_op);
        if (op == ARPOP_REQUEST) op_str = "request";
        else if (op == ARPOP_REPLY) op_str = "reply";

        printf("l3 (arp): operation: %s (%d)", op_str, op);

        // arp addresses (assuming ethernet/ipv4)
        if (ntohs(arp->ar_hrd) == ARPHRD_ETHER && ntohs(arp->ar_pro) == ETHERTYPE_IP) {
            const u_char *arp_data = (const u_char *)(arp + 1);

            // sender hardware address (6 bytes)
            printf(" | sender mac: %02x:%02x:%02x:%02x:%02x:%02x",
                   arp_data[0], arp_data[1], arp_data[2], arp_data[3], arp_data[4], arp_data[5]);

            // sender protocol address (4 bytes)
            struct in_addr sender_ip;
            memcpy(&sender_ip, arp_data + 6, 4);
            printf(" | sender ip: %s", inet_ntoa(sender_ip));

            // target hardware address (6 bytes)
            printf(" | target mac: %02x:%02x:%02x:%02x:%02x:%02x",
                   arp_data[10], arp_data[11], arp_data[12], arp_data[13], arp_data[14], arp_data[15]);

            // target protocol address (4 bytes)
            struct in_addr target_ip;
            memcpy(&target_ip, arp_data + 16, 4);
            printf(" | target ip: %s", inet_ntoa(target_ip));
        }

        printf("\nhw type: %d | proto type: 0x%04x | hw len: %d | proto len: %d\n",
               ntohs(arp->ar_hrd), ntohs(arp->ar_pro), arp->ar_hln, arp->ar_pln);

    } else {
        printf("ethertype: unknown (0x%04x)\n", ethertype);
    }
}
/* ############## LLM Generated Code Ends ################ */

// apply filter for specific protocols
int apply_filter(pcap_t *handle, const char *filter_expr) {
    struct bpf_program filter;

    if (pcap_compile(handle, &filter, filter_expr, 0, PCAP_NETMASK_UNKNOWN) == -1) {
        fprintf(stderr, "couldn't parse filter %s: %s\n", filter_expr, pcap_geterr(handle));
        return -1;
    }

    if (pcap_setfilter(handle, &filter) == -1) {
        fprintf(stderr, "couldn't install filter %s: %s\n", filter_expr, pcap_geterr(handle));
        pcap_freecode(&filter);
        return -1;
    }

    pcap_freecode(&filter);
    return 0;
}

// start sniffing with optional filter
void start_sniffing(pcap_t *handle, const char *filter_expr) {
    // clear previous session packets
    clear_stored_packets();

    // apply filter if specified
    if (filter_expr && strlen(filter_expr) > 0) {
        if (apply_filter(handle, filter_expr) == -1) {
            return;
        }
        printf("[c-shark] applied filter: %s\n", filter_expr);
    }

    printf("[c-shark] starting packet capture... (press ctrl+c to stop)\n\n");

    capture_active = 1;
    packet_count = 0;
    global_handle = handle;

    // start capture loop
    int result = pcap_loop(handle, -1, process_packet, NULL);

    capture_active = 0;
    global_handle = NULL;

    if (result == -1) {
        fprintf(stderr, "pcap_loop failed: %s\n", pcap_geterr(handle));
    } else if (result == -2) {
        // normal termination via pcap_breakloop
    }

    printf("\n[c-shark] captured %d packets\n", packet_count);
}

// show available interfaces
void show_interfaces(void) {
    pcap_if_t *alldevsp, *device;
    char errbuf[PCAP_ERRBUF_SIZE];
    int i = 0;

    printf("[c-shark] the command-line packet predator\n");
    printf("==============================================\n");
    printf("[c-shark] searching for available interfaces... found!\n\n");

    if (pcap_findalldevs(&alldevsp, errbuf) == -1) {
        fprintf(stderr, "error finding devices: %s\n", errbuf);
        return;
    }

    for (device = alldevsp; device; device = device->next) {
        printf("%d. %s", ++i, device->name);
        if (device->description) {
            printf(" (%s)", device->description);
        }
        printf("\n");
    }

    pcap_freealldevs(alldevsp);
}

// select interface
pcap_t* select_interface(void) {
    pcap_if_t *alldevsp, *device;
    char errbuf[PCAP_ERRBUF_SIZE];
    int choice, count = 0;
    pcap_t *handle = NULL;

    if (pcap_findalldevs(&alldevsp, errbuf) == -1) {
        fprintf(stderr, "error finding devices: %s\n", errbuf);
        return NULL;
    }

    // count devices
    for (device = alldevsp; device; device = device->next) {
        count++;
    }

    printf("\nselect an interface to sniff (1-%d): ", count);
    if (scanf("%d", &choice) != 1 || choice < 1 || choice > count) {
        printf("invalid selection\n");
        pcap_freealldevs(alldevsp);
        return NULL;
    }

    // find selected device
    device = alldevsp;
    for (int i = 1; i < choice; i++) {
        device = device->next;
    }

    printf("\n[c-shark] interface '%s' selected. what's next?\n\n", device->name);

    // open device
    handle = pcap_open_live(device->name, SNAP_LEN, PROMISCUOUS, TIMEOUT_MS, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "couldn't open device %s: %s\n", device->name, errbuf);
    }

    pcap_freealldevs(alldevsp);
    return handle;
}

// inspect detailed packet information
void inspect_packet_detail(int packet_id) {
    if (packet_id < 1 || packet_id > stored_count) {
        printf("invalid packet id: %d\n", packet_id);
        return;
    }

    stored_packet_t *pkt = &stored_packets[packet_id - 1];

    printf("\n=== detailed packet analysis ===\n");
    printf("packet #%d\n", packet_id);
    printf("timestamp: %ld.%06ld\n", pkt->timestamp.tv_sec, pkt->timestamp.tv_usec);
    printf("captured length: %d bytes\n", pkt->caplen);
    printf("original length: %d bytes\n", pkt->length);
    printf("\n");

    // full hex dump
    printf("complete packet hex dump:\n");
    print_hex_dump(pkt->data, pkt->caplen, pkt->caplen);

    printf("\n");

    // detailed header analysis
    if (pkt->caplen >= sizeof(struct ether_header)) {
        struct ether_header *eth = (struct ether_header *)pkt->data;

        printf("=== ethernet header analysis ===\n");
        printf("destination mac: %02x:%02x:%02x:%02x:%02x:%02x\n",
               eth->ether_dhost[0], eth->ether_dhost[1], eth->ether_dhost[2],
               eth->ether_dhost[3], eth->ether_dhost[4], eth->ether_dhost[5]);
        printf("source mac: %02x:%02x:%02x:%02x:%02x:%02x\n",
               eth->ether_shost[0], eth->ether_shost[1], eth->ether_shost[2],
               eth->ether_shost[3], eth->ether_shost[4], eth->ether_shost[5]);
        printf("ethertype: 0x%04x\n", ntohs(eth->ether_type));
        printf("\n");

        uint16_t ethertype = ntohs(eth->ether_type);

        if (ethertype == ETHERTYPE_IP && pkt->caplen >= sizeof(struct ether_header) + sizeof(struct iphdr)) {
            struct iphdr *iph = (struct iphdr *)(pkt->data + sizeof(struct ether_header));

            printf("=== ipv4 header analysis ===\n");
            printf("version: %d\n", iph->version);
            printf("header length: %d bytes\n", iph->ihl * 4);
            printf("type of service: 0x%02x\n", iph->tos);
            printf("total length: %d bytes\n", ntohs(iph->tot_len));
            printf("identification: 0x%04x\n", ntohs(iph->id));
            printf("flags: 0x%04x\n", ntohs(iph->frag_off) & 0xe000);
            printf("fragment offset: %d\n", ntohs(iph->frag_off) & 0x1fff);
            printf("time to live: %d\n", iph->ttl);
            printf("protocol: %d\n", iph->protocol);
            printf("header checksum: 0x%04x\n", ntohs(iph->check));

            char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &iph->saddr, src_ip, INET_ADDRSTRLEN);
            inet_ntop(AF_INET, &iph->daddr, dst_ip, INET_ADDRSTRLEN);
            printf("source ip: %s\n", src_ip);
            printf("destination ip: %s\n", dst_ip);
            printf("\n");
        }
    }
}

// inspect last capture session
void inspect_last_session(void) {
    if (stored_count == 0) {
        printf("\nno packets stored. run a capture session first.\n\n");
        return;
    }

    printf("\n=== last session summary ===\n");
    printf("total packets captured: %d\n\n", stored_count);

    // show packet summary
    for (int i = 0; i < stored_count && i < 50; i++) { // limit display to first 50
        stored_packet_t *pkt = &stored_packets[i];

        printf("packet #%d | timestamp: %ld.%06ld | length: %d bytes",
               i + 1, pkt->timestamp.tv_sec, pkt->timestamp.tv_usec, pkt->length);

        // basic protocol info
        if (pkt->caplen >= sizeof(struct ether_header)) {
            struct ether_header *eth = (struct ether_header *)pkt->data;
            uint16_t ethertype = ntohs(eth->ether_type);

            if (ethertype == ETHERTYPE_IP && pkt->caplen >= sizeof(struct ether_header) + sizeof(struct iphdr)) {
                struct iphdr *iph = (struct iphdr *)(pkt->data + sizeof(struct ether_header));
                char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &iph->saddr, src_ip, INET_ADDRSTRLEN);
                inet_ntop(AF_INET, &iph->daddr, dst_ip, INET_ADDRSTRLEN);

                const char *proto = "unknown";
                if (iph->protocol == IPPROTO_TCP) proto = "tcp";
                else if (iph->protocol == IPPROTO_UDP) proto = "udp";
                else if (iph->protocol == IPPROTO_ICMP) proto = "icmp";

                printf(" | %s: %s -> %s", proto, src_ip, dst_ip);
            } else if (ethertype == ETHERTYPE_ARP) {
                printf(" | arp");
            } else if (ethertype == ETHERTYPE_IPV6) {
                printf(" | ipv6");
            }
        }

        printf("\n");
    }

    if (stored_count > 50) {
        printf("... and %d more packets\n", stored_count - 50);
    }

    // allow detailed inspection
    printf("\nenter packet id for detailed analysis (or 0 to return): ");
    int packet_id;
    if (scanf("%d", &packet_id) == 1 && packet_id > 0) {
        inspect_packet_detail(packet_id);
        printf("\npress enter to continue...");
        getchar(); // consume newline
        getchar(); // wait for enter
    }

    printf("\n");
}

// show main menu and handle user input
void show_menu(pcap_t *handle) {
    int choice;
    char filter_input[256];

        while (1) {
            printf("1. start sniffing (all packets)\n");
            printf("2. start sniffing (with filters)\n");
            printf("3. inspect last session\n");
            printf("4. exit c-shark\n\n");
            printf("select an option (1-4): ");

            int menu_result = scanf("%d", &choice);
            if (menu_result == EOF || feof(stdin)) {
                printf("\n[c-shark] exiting...\n");
                if (global_handle) pcap_close(global_handle);
                clear_stored_packets();
                exit(0);
            }
            if (menu_result != 1) {
                printf("invalid input\n\n");
                int c;
                while ((c = getchar()) != '\n' && c != EOF);
                continue;
            }


        switch (choice) {
            case 1:
                start_sniffing(handle, NULL);
                break;

            case 2:
                printf("\navailable filters:\n");
                printf("- http: capture http traffic\n");
                printf("- https: capture https/tls traffic\n");
                printf("- dns: capture dns traffic\n");
                printf("- arp: capture arp traffic\n");
                printf("- tcp: capture tcp traffic\n");
                printf("- udp: capture udp traffic\n");
                printf("- icmp: capture icmp traffic\n");
                printf("- custom: enter custom bpf filter\n\n");

                printf("enter filter (or press enter for all): ");
                getchar(); // consume newline
                if (fgets(filter_input, sizeof(filter_input), stdin) == NULL) {
                    break;
                }

                // remove newline
                filter_input[strcspn(filter_input, "\n")] = 0;

                // map common filter names to bpf expressions
                const char *bpf_filter = filter_input;
                if (strcmp(filter_input, "http") == 0) {
                    bpf_filter = "tcp port 80";
                } else if (strcmp(filter_input, "https") == 0) {
                    bpf_filter = "tcp port 443";
                } else if (strcmp(filter_input, "dns") == 0) {
                    bpf_filter = "udp port 53 or tcp port 53";
                } else if (strcmp(filter_input, "arp") == 0) {
                    bpf_filter = "arp";
                } else if (strcmp(filter_input, "tcp") == 0) {
                    bpf_filter = "tcp";
                } else if (strcmp(filter_input, "udp") == 0) {
                    bpf_filter = "udp";
                } else if (strcmp(filter_input, "icmp") == 0) {
                    bpf_filter = "icmp or icmp6";
                }

                start_sniffing(handle, strlen(bpf_filter) > 0 ? bpf_filter : NULL);
                break;

            case 3:
                inspect_last_session();
                break;

            case 4:
                printf("[c-shark] exiting...\n");
                return;

            default:
                printf("invalid option. please select 1-4\n\n");
        }
    }
}

// main function
int main(void) {
    pcap_t *handle;

    // check if running as root
    if (geteuid() != 0) {
        fprintf(stderr, "this program must be run as root (use sudo)\n");
        return 1;
    }

    // setup signal handlers
    setup_signals();

    // show available interfaces
    show_interfaces();

    // let user select interface
    handle = select_interface();
    if (handle == NULL) {
        return 1;
    }

    // show menu and handle user input
    show_menu(handle);

    // cleanup
    pcap_close(handle);
    clear_stored_packets();

    return 0;
}
