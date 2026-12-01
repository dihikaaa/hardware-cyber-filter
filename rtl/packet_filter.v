// Dual-stack (IPv4 + IPv6) hardware packet filter.
//
// An upstream parser presents one packet header per clock with packet_valid.
// For IPv4 packets (is_ipv6 = 0) the addresses sit in bits [31:0] of
// source_ip / dest_ip and the upper bits are ignored. For IPv6 packets
// (is_ipv6 = 1) all 128 bits are used, and `protocol` carries the final
// Next Header value (after any extension headers).
//
// Rules, first match wins:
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

            // Rules 1 and 2: source address blocking
            if (src_blocked_v4 || src_blocked_v6)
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
