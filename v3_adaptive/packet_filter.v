// Dual-stack (IPv4 + IPv6) hardware packet filter, v3: adds 4 writable
// "learned" source-block slots that software can fill at run time.
//
// v2 had every rule fixed as a parameter (wired in at synthesis). v3 keeps
// those fixed rules and adds a rule table that an outside controller (the
// Python IDS) writes through the rule_* pins while packets keep flowing.
//
// Rule write port: when rule_we = 1 at a rising clock edge, slot rule_index
// is loaded with {rule_valid, rule_is_ipv6, rule_ip}. rule_valid = 0 clears
// the slot. A write never stalls packet checking: a packet in the same
// cycle as the write is checked against the OLD table, and every packet
// from the next cycle on sees the new rule.
//
// An upstream parser presents one packet header per clock with packet_valid.
// For IPv4 packets (is_ipv6 = 0) the addresses sit in bits [31:0] of
// source_ip / dest_ip and the upper bits are ignored. For IPv6 packets
// (is_ipv6 = 1) all 128 bits are used, and `protocol` carries the final
// Next Header value (after any extension headers).
//
// Rules, first match wins:
//   0    learned source block: source address is in a valid rule slot
//   1-2  blocked source address (2 IPv4, 2 IPv6)
//   3    blocked destination address (1 IPv4, 1 IPv6)
//   4    blocked destination port 23
//   5    blocked protocol: UDP (17), a demo policy
//   6    SYN flood:  the SYN_THRESHOLD-th TCP SYN in a window is dropped
//   7    ICMP flood: the ICMP_THRESHOLD-th ICMP (IPv4 proto 1) or
//        ICMPv6 (IPv6 next header 58) packet in a window is dropped
// The window is 8 valid packets, IPv4 and IPv6 counted together.

module packet_filter #(

    // IPv4 rules
    parameter [31:0]  BLOCKED_IP        = 32'hC0A80164,   // 192.168.1.100
    parameter [31:0]  BLOCKED_IP_2      = 32'h0A000032,   // 10.0.0.50
    parameter [31:0]  BLOCKED_DEST_IP   = 32'hC0A801C8,   // 192.168.1.200

    // IPv6 rules (2001:db8::/32 is the documentation range)
    parameter [127:0] BLOCKED_IP6       = 128'h2001_0db8_0000_0000_0000_0000_0bad_0001, // 2001:db8::bad:1
    parameter [127:0] BLOCKED_IP6_2     = 128'h2001_0db8_0000_0000_0000_0000_0bad_0002, // 2001:db8::bad:2
    parameter [127:0] BLOCKED_DEST_IP6  = 128'h2001_0db8_0000_0000_0000_0000_0000_0200, // 2001:db8::200

    parameter [15:0]  BLOCKED_PORT      = 16'd23,
    parameter [7:0]   BLOCKED_PROTOCOL  = 8'd17,

    parameter SYN_THRESHOLD  = 4,
    parameter ICMP_THRESHOLD = 4

)(
    input wire clk,
    input wire reset,
    input wire packet_valid,

    input wire          is_ipv6,
    input wire [127:0]  source_ip,
    input wire [127:0]  dest_ip,
    input wire [15:0]   dest_port,
    input wire [7:0]    protocol,
    input wire          tcp_syn,

    // Rule write port (driven by the software control plane)
    input wire          rule_we,        // 1 = write slot rule_index this clock
    input wire [1:0]    rule_index,     // which of the 4 slots
    input wire          rule_valid,     // 1 = store rule, 0 = clear slot
    input wire          rule_is_ipv6,   // address family of rule_ip
    input wire [127:0]  rule_ip,        // source address to block (IPv4 in [31:0])

    output reg allow,
    output reg drop
);

    localparam TCP    = 8'd6;
    localparam ICMP   = 8'd1;
    localparam ICMPV6 = 8'd58;

    reg [3:0] syn_count;
    reg [3:0] icmp_count;
    reg [3:0] window_count;

    // Packet classification shared by both always blocks
    wire is_syn  = (protocol == TCP) && tcp_syn;
    wire is_icmp = is_ipv6 ? (protocol == ICMPV6) : (protocol == ICMP);

    // Address rules for each stack
    wire src_blocked_v4 = !is_ipv6 && ((source_ip[31:0] == BLOCKED_IP) ||
                                       (source_ip[31:0] == BLOCKED_IP_2));
    wire src_blocked_v6 =  is_ipv6 && ((source_ip == BLOCKED_IP6) ||
                                       (source_ip == BLOCKED_IP6_2));
    wire dst_blocked_v4 = !is_ipv6 && (dest_ip[31:0] == BLOCKED_DEST_IP);
    wire dst_blocked_v6 =  is_ipv6 && (dest_ip == BLOCKED_DEST_IP6);


    // Learned rule slots. Each slot is a register (valid bit, address
    // family bit, 128-bit address) with its own comparator, so all 4 slots
    // are checked in parallel in the same cycle.
    wire [3:0] slot_hit;

    genvar i;
    generate
        for (i = 0; i < 4; i = i + 1) begin : slot
            reg         valid;
            reg         is_v6;
            reg [127:0] ip;

            // Only the valid bit is reset. The address bits do not need
            // it: while valid = 0 the slot is ignored. Leaving them out of
            // reset cuts the reset net from ~530 flip-flops to ~16 and
            // lets synthesis use smaller flip-flops without reset.
            always @(posedge clk or posedge reset) begin
                if (reset)
                    valid <= 1'b0;
                else if (rule_we && (rule_index == i))
                    valid <= rule_valid;
            end

            always @(posedge clk) begin
                if (rule_we && (rule_index == i)) begin
                    is_v6 <= rule_is_ipv6;
                    // IPv4 rules keep only the low 32 bits
                    ip    <= rule_is_ipv6 ? rule_ip : {96'd0, rule_ip[31:0]};
                end
            end

            // A slot matches only packets of its own address family
            assign slot_hit[i] = valid && (is_v6 == is_ipv6) &&
                                 (is_ipv6 ? (source_ip == ip)
                                          : (source_ip[31:0] == ip[31:0]));
        end
    endgenerate

    wire learned_block = |slot_hit;


    // Sequential traffic monitoring
    always @(posedge clk or posedge reset) begin

        if (reset) begin
            syn_count    <= 4'd0;
            icmp_count   <= 4'd0;
            window_count <= 4'd0;
        end

        else if (packet_valid) begin

            if (window_count == 4'd7) begin
                // Window wraps: counters restart, and this packet is
                // counted in the new window
                window_count <= 4'd0;
                syn_count    <= is_syn  ? 4'd1 : 4'd0;
                icmp_count   <= is_icmp ? 4'd1 : 4'd0;
            end

            else begin
                window_count <= window_count + 1'b1;
                if (is_syn)
                    syn_count <= syn_count + 1'b1;
                if (is_icmp)
                    icmp_count <= icmp_count + 1'b1;
            end

        end
    end


    // Combinational packet filtering
    always @(*) begin

        allow = 1'b0;
        drop  = 1'b0;

        if (packet_valid) begin

            // Rule 0: source address learned by the software IDS
            if (learned_block)
                drop = 1'b1;

            // Rules 1 and 2: source address blocking
            else if (src_blocked_v4 || src_blocked_v6)
                drop = 1'b1;

            // Rule 3: destination address blocking
            else if (dst_blocked_v4 || dst_blocked_v6)
                drop = 1'b1;

            // Rule 4: destination port filtering
            else if (dest_port == BLOCKED_PORT)
                drop = 1'b1;

            // Rule 5: protocol filtering
            else if (protocol == BLOCKED_PROTOCOL)
                drop = 1'b1;

            // Rule 6: TCP SYN flood. syn_count holds the SYNs seen BEFORE
            // this packet, so >= THRESHOLD-1 drops the THRESHOLD-th SYN.
            else if (is_syn && (syn_count >= SYN_THRESHOLD - 1))
                drop = 1'b1;

            // Rule 7: ICMP / ICMPv6 flood
            else if (is_icmp && (icmp_count >= ICMP_THRESHOLD - 1))
                drop = 1'b1;

            else
                allow = 1'b1;

        end
    end

endmodule
