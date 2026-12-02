`timescale 1ns/1ps

// Testbench for the dual-stack packet filter.
// allow/drop are combinational, so each check reads them in the SAME cycle,
// before the clock edge that updates the flood counters.

module packet_filter_tb;

    reg clk;
    reg reset;
    reg packet_valid;

    reg          is_ipv6;
    reg [127:0]  source_ip;
    reg [127:0]  dest_ip;
    reg [15:0]   dest_port;
    reg [7:0]    protocol;
    reg          tcp_syn;

    wire allow;
    wire drop;

    integer pass_count = 0;
    integer fail_count = 0;

    // IPv6 test addresses (2001:db8::/32 documentation range)
    localparam [127:0] V6_CLIENT  = 128'h2001_0db8_0000_0000_0000_0000_0000_0005; // 2001:db8::5
    localparam [127:0] V6_SERVER  = 128'h2001_0db8_0000_0000_0000_0000_0000_0010; // 2001:db8::10
    localparam [127:0] V6_BAD_1   = 128'h2001_0db8_0000_0000_0000_0000_0bad_0001; // blocked source
    localparam [127:0] V6_BAD_2   = 128'h2001_0db8_0000_0000_0000_0000_0bad_0002; // blocked source
    localparam [127:0] V6_BAD_DST = 128'h2001_0db8_0000_0000_0000_0000_0000_0200; // blocked destination
    localparam [127:0] V6_LOW32   = 128'h2001_0db8_0000_0000_0000_0000_c0a8_0164; // ends in 192.168.1.100

    packet_filter uut (
        .clk(clk),
        .reset(reset),
        .packet_valid(packet_valid),
        .is_ipv6(is_ipv6),
        .source_ip(source_ip),
        .dest_ip(dest_ip),
        .dest_port(dest_port),
        .protocol(protocol),
        .tcp_syn(tcp_syn),
        // v3 rule port held idle: the table stays empty, so v2 behaviour
        // must be unchanged
        .rule_we(1'b0),
        .rule_index(2'd0),
        .rule_valid(1'b0),
        .rule_is_ipv6(1'b0),
        .rule_ip(128'd0),
        .allow(allow),
        .drop(drop)
    );

    always #5 clk = ~clk;


    task reset_filter;
        begin
            @(negedge clk);
            packet_valid = 0;
            reset = 1;
            @(negedge clk);
            reset = 0;
        end
    endtask


    // Present one packet, check the decision before the clock edge,
    // then let the edge update the counters.
    task check;
        input         v6;
        input [127:0] src;
        input [127:0] dst;
        input [15:0]  port;
        input [7:0]   proto;
        input         syn;
        input         expected_drop;
        input [8*44-1:0] test_name;   // 44 characters
        begin
            @(negedge clk);
            is_ipv6   = v6;
            source_ip = src;
            dest_ip   = dst;
            dest_port = port;
            protocol  = proto;
            tcp_syn   = syn;
            packet_valid = 1;

            #4;

            if ((drop === expected_drop) && (allow === !expected_drop)) begin
                $display("PASS: %0s | ALLOW=%b DROP=%b", test_name, allow, drop);
                pass_count = pass_count + 1;
            end
            else begin
                $display("FAIL: %0s | ALLOW=%b DROP=%b", test_name, allow, drop);
                fail_count = fail_count + 1;
            end

            @(posedge clk);
            @(negedge clk);
            packet_valid = 0;
        end
    endtask


    // IPv4 packets use the low 32 bits of the address ports
    task check4;
        input [31:0] src;
        input [31:0] dst;
        input [15:0] port;
        input [7:0]  proto;
        input        syn;
        input        expected_drop;
        input [8*44-1:0] test_name;
        begin
            check(1'b0, {96'd0, src}, {96'd0, dst}, port, proto, syn, expected_drop, test_name);
        end
    endtask


    initial begin

        clk = 0;
        reset = 1;
        packet_valid = 0;
        is_ipv6 = 0;
        source_ip = 0;
        dest_ip = 0;
        dest_port = 0;
        protocol = 0;
        tcp_syn = 0;

        #12;
        reset = 0;

        $display("\n==================================");
        $display(" HARDWARE PACKET FILTER TEST");
        $display("==================================\n");

        // ---------------- IPv4: static rules ----------------
        check4(32'hC0A80132, 32'hC0A8010A, 16'd80,  8'd6,  0, 0, "IPv4 normal HTTP packet");
        check4(32'hC0A80164, 32'hC0A8010A, 16'd80,  8'd6,  0, 1, "IPv4 blocked source IP 1");
        check4(32'h0A000032, 32'hC0A8010A, 16'd80,  8'd6,  0, 1, "IPv4 blocked source IP 2");
        check4(32'hC0A80132, 32'hC0A801C8, 16'd80,  8'd6,  0, 1, "IPv4 blocked destination IP");
        check4(32'hC0A80132, 32'hC0A8010A, 16'd23,  8'd6,  0, 1, "IPv4 restricted port 23");
        check4(32'hC0A80132, 32'hC0A8010A, 16'd53,  8'd17, 0, 1, "IPv4 restricted UDP protocol");
        check4(32'hC0A80120, 32'hC0A8010A, 16'd443, 8'd6,  0, 0, "IPv4 normal HTTPS packet");
        check4(32'hC0A80164, 32'hC0A8010A, 16'd23,  8'd6,  0, 1, "IPv4 both IP and port restricted");

        // ---------------- IPv4: SYN flood ----------------
        reset_filter();
        check4(32'hC0A80132, 32'hC0A8010A, 16'd80, 8'd6, 1, 0, "IPv4 SYN packet 1");
        check4(32'hC0A80132, 32'hC0A8010A, 16'd80, 8'd6, 1, 0, "IPv4 SYN packet 2");
        check4(32'hC0A80132, 32'hC0A8010A, 16'd80, 8'd6, 1, 0, "IPv4 SYN packet 3");
        check4(32'hC0A80132, 32'hC0A8010A, 16'd80, 8'd6, 1, 1, "IPv4 SYN packet 4 (threshold reached)");
        check4(32'hC0A80132, 32'hC0A8010A, 16'd80, 8'd6, 1, 1, "IPv4 SYN packet 5 (still dropped)");

        // ---------------- IPv4: ICMP flood + window reset ----------------
        reset_filter();
        check4(32'hC0A80132, 32'hC0A8010A, 16'd0, 8'd1, 0, 0, "IPv4 ICMP packet 1");
        check4(32'hC0A80132, 32'hC0A8010A, 16'd0, 8'd1, 0, 0, "IPv4 ICMP packet 2");
        check4(32'hC0A80132, 32'hC0A8010A, 16'd0, 8'd1, 0, 0, "IPv4 ICMP packet 3");
        check4(32'hC0A80132, 32'hC0A8010A, 16'd0, 8'd1, 0, 1, "IPv4 ICMP packet 4 (threshold reached)");
        check4(32'hC0A80132, 32'hC0A8010A, 16'd0, 8'd1, 0, 1, "IPv4 ICMP packet 5 (still dropped)");
        check4(32'hC0A80132, 32'hC0A8010A, 16'd443, 8'd6, 0, 0, "IPv4 normal HTTPS (window pkt 6)");
        check4(32'hC0A80132, 32'hC0A8010A, 16'd443, 8'd6, 0, 0, "IPv4 normal HTTPS (window pkt 7)");
        check4(32'hC0A80132, 32'hC0A8010A, 16'd443, 8'd6, 0, 0, "IPv4 normal HTTPS (window pkt 8)");
        check4(32'hC0A80132, 32'hC0A8010A, 16'd0,   8'd1, 0, 0, "IPv4 ICMP in new window (allowed)");

        // ---------------- IPv6: static rules ----------------
        reset_filter();
        check(1, V6_CLIENT, V6_SERVER,  16'd443, 8'd6,  0, 0, "IPv6 normal HTTPS packet");
        check(1, V6_BAD_1,  V6_SERVER,  16'd80,  8'd6,  0, 1, "IPv6 blocked source IP 1");
        check(1, V6_BAD_2,  V6_SERVER,  16'd80,  8'd6,  0, 1, "IPv6 blocked source IP 2");
        check(1, V6_CLIENT, V6_BAD_DST, 16'd80,  8'd6,  0, 1, "IPv6 blocked destination IP");
        check(1, V6_CLIENT, V6_SERVER,  16'd23,  8'd6,  0, 1, "IPv6 restricted port 23");
        check(1, V6_CLIENT, V6_SERVER,  16'd53,  8'd17, 0, 1, "IPv6 restricted UDP");
        check(1, V6_LOW32,  V6_SERVER,  16'd80,  8'd6,  0, 0, "IPv6 ending in a blocked IPv4 (allowed)");

        // ---------------- IPv6: ICMPv6 flood ----------------
        reset_filter();
        check(1, V6_CLIENT, V6_SERVER, 16'd0, 8'd58, 0, 0, "ICMPv6 packet 1");
        check(1, V6_CLIENT, V6_SERVER, 16'd0, 8'd58, 0, 0, "ICMPv6 packet 2");
        check(1, V6_CLIENT, V6_SERVER, 16'd0, 8'd58, 0, 0, "ICMPv6 packet 3");
        check(1, V6_CLIENT, V6_SERVER, 16'd0, 8'd58, 0, 1, "ICMPv6 packet 4 (threshold reached)");
        check4(32'hC0A80132, 32'hC0A8010A, 16'd0, 8'd58, 0, 0, "IPv4 proto 58 is not ICMP (allowed)");
        check(1, V6_CLIENT, V6_SERVER, 16'd0, 8'd1, 0, 0, "IPv6 next header 1 is not ICMPv6");

        // ---------------- IPv6: SYN flood ----------------
        reset_filter();
        check(1, V6_CLIENT, V6_SERVER, 16'd80, 8'd6, 1, 0, "IPv6 SYN packet 1");
        check(1, V6_CLIENT, V6_SERVER, 16'd80, 8'd6, 1, 0, "IPv6 SYN packet 2");
        check(1, V6_CLIENT, V6_SERVER, 16'd80, 8'd6, 1, 0, "IPv6 SYN packet 3");
        check(1, V6_CLIENT, V6_SERVER, 16'd80, 8'd6, 1, 1, "IPv6 SYN packet 4 (threshold reached)");

        $display("\n==================================");
        $display(" SIMULATION SUMMARY");
        $display("==================================");
        $display("Total Passed: %0d", pass_count);
        $display("Total Failed: %0d", fail_count);
        if (fail_count == 0)
            $display("RESULT: ALL TESTS PASSED");
        else
            $display("RESULT: SOME TESTS FAILED");
        $display("==================================\n");

        $finish;
    end

    initial begin
        $dumpfile("v2_regression.vcd");
        $dumpvars(0, packet_filter_tb);
    end

endmodule
