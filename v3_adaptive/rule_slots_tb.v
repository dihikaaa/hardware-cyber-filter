`timescale 1ns/1ps

// Tests for the v3 learned rule slots (rule 0). The fixed v2 rules are
// checked separately by packet_filter_tb_v2_regression.v.
//
// All test packets are TCP, non-SYN, to port 80, so none of the fixed
// rules (blocked IPs, port 23, UDP, SYN/ICMP flood) can fire. Any drop
// here comes from the learned slots.

module rule_slots_tb;

    reg clk = 0;
    reg reset = 1;
    reg packet_valid = 0;

    reg          is_ipv6 = 0;
    reg [127:0]  source_ip = 0;
    reg [127:0]  dest_ip = 0;
    reg [15:0]   dest_port = 16'd80;
    reg [7:0]    protocol = 8'd6;
    reg          tcp_syn = 0;

    reg          rule_we = 0;
    reg [1:0]    rule_index = 0;
    reg          rule_valid = 0;
    reg          rule_is_ipv6 = 0;
    reg [127:0]  rule_ip = 0;

    wire allow, drop;

    packet_filter uut (
        .clk(clk), .reset(reset), .packet_valid(packet_valid),
        .is_ipv6(is_ipv6), .source_ip(source_ip), .dest_ip(dest_ip),
        .dest_port(dest_port), .protocol(protocol), .tcp_syn(tcp_syn),
        .rule_we(rule_we), .rule_index(rule_index), .rule_valid(rule_valid),
        .rule_is_ipv6(rule_is_ipv6), .rule_ip(rule_ip),
        .allow(allow), .drop(drop)
    );

    always #5 clk = ~clk;

    localparam [127:0] ATTACKER_A = 128'h0A000005;   // 10.0.0.5
    localparam [127:0] ATTACKER_B = 128'h0A000006;   // 10.0.0.6
    localparam [127:0] ATTACKER_C = 128'h0A000007;   // 10.0.0.7
    localparam [127:0] SERVER     = 128'h0A000001;   // 10.0.0.1
    localparam [127:0] V6_ATTACK  = 128'h2001_0db8_0000_0000_0000_0000_0bad_0099; // 2001:db8::bad:99
    localparam [127:0] V6_SERVER  = 128'h2001_0db8_0000_0000_0000_0000_0000_0010;
    // IPv6 address whose low 32 bits equal 10.0.0.5
    localparam [127:0] V6_LOW32_A = 128'h2001_0db8_0000_0000_0000_0000_0a00_0005;

    integer pass_count = 0, fail_count = 0;

    // Present one packet for one clock and check the decision
    task send;
        input         v6;
        input [127:0] src;
        input         expect_drop;
        input [8*40-1:0] name;
        begin
            @(negedge clk);
            is_ipv6 = v6;
            source_ip = src;
            dest_ip = v6 ? V6_SERVER : SERVER;
            packet_valid = 1;
            #1;
            check(expect_drop, name);
            @(negedge clk);
            packet_valid = 0;
        end
    endtask

    // Write (or clear) one slot; no packet in this cycle
    task write_slot;
        input [1:0]   idx;
        input         valid;
        input         v6;
        input [127:0] ip;
        begin
            @(negedge clk);
            rule_we = 1; rule_index = idx; rule_valid = valid;
            rule_is_ipv6 = v6; rule_ip = ip;
            @(negedge clk);
            rule_we = 0;
        end
    endtask

    task check;
        input expect_drop;
        input [8*40-1:0] name;
        begin
            if (drop === expect_drop && allow === !expect_drop) begin
                $display("PASS  %0s  (drop=%b)", name, drop);
                pass_count = pass_count + 1;
            end else begin
                $display("FAIL  %0s  (drop=%b allow=%b, expected drop=%b)", name, drop, allow, expect_drop);
                fail_count = fail_count + 1;
            end
        end
    endtask

    initial begin
        $dumpfile("rule_slots.vcd");
        $dumpvars(0, rule_slots_tb);

        #12 reset = 0;
        $display("\n===== v3 learned rule slot tests =====");

        // 1. Empty table: nothing is blocked
        send(0, ATTACKER_A, 0, "T1 empty table, 10.0.0.5 allowed");

        // 2. Software writes slot 0 = 10.0.0.5, next packet is dropped
        write_slot(0, 1, 0, ATTACKER_A);
        send(0, ATTACKER_A, 1, "T2 after write, 10.0.0.5 dropped");
        send(0, SERVER,     0, "T2 other IPv4 source still allowed");

        // 3. Write and packet in the SAME cycle: no stall. The packet in
        //    the write cycle sees the old table, the next one the new rule.
        @(negedge clk);
        rule_we = 1; rule_index = 1; rule_valid = 1; rule_is_ipv6 = 0; rule_ip = ATTACKER_B;
        is_ipv6 = 0; source_ip = ATTACKER_B; dest_ip = SERVER; packet_valid = 1;
        #1 check(0, "T3 same-cycle packet uses old table");
        @(negedge clk);
        rule_we = 0;
        #1 check(1, "T3 next cycle uses new rule");
        @(negedge clk);
        packet_valid = 0;

        // 4. An IPv4 rule must not match an IPv6 packet with the same low 32 bits
        send(1, V6_LOW32_A, 0, "T4 IPv4 rule ignores IPv6 packet");

        // 5. IPv6 rule in slot 2
        write_slot(2, 1, 1, V6_ATTACK);
        send(1, V6_ATTACK, 1, "T5 IPv6 learned rule drops");
        send(1, V6_SERVER, 0, "T5 other IPv6 source allowed");

        // 6. Clear slot 0: 10.0.0.5 is allowed again (rule expiry)
        write_slot(0, 0, 0, 128'd0);
        send(0, ATTACKER_A, 0, "T6 cleared slot, 10.0.0.5 allowed");

        // 7. Overwrite slot 1 (table full -> replace a rule)
        write_slot(1, 1, 0, ATTACKER_C);
        send(0, ATTACKER_B, 0, "T7 old rule gone, 10.0.0.6 allowed");
        send(0, ATTACKER_C, 1, "T7 new rule, 10.0.0.7 dropped");

        // 8. All 4 slots used at once
        write_slot(0, 1, 0, ATTACKER_A);
        write_slot(3, 1, 0, ATTACKER_B);
        send(0, ATTACKER_A, 1, "T8 slot 0 active");
        send(0, ATTACKER_C, 1, "T8 slot 1 active");
        send(1, V6_ATTACK,  1, "T8 slot 2 active");
        send(0, ATTACKER_B, 1, "T8 slot 3 active");

        // 9. Reset clears the whole table
        @(negedge clk) reset = 1;
        @(negedge clk) reset = 0;
        send(0, ATTACKER_A, 0, "T9 after reset, table empty");

        $display("\nTotal Passed: %0d", pass_count);
        $display("Total Failed: %0d", fail_count);
        if (fail_count == 0) $display("RESULT: ALL TESTS PASSED");
        else                 $display("RESULT: SOME TESTS FAILED");
        $finish;
    end

endmodule
