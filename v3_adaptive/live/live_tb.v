`timescale 1ns/1ps

// Live testbench for v3: reads commands from standard input, one per line.
// Driven by software/adaptive_hw.py.
//
//   0 is_ipv6 source_ip dest_ip protocol tcp_syn dest_port      (packet, hex)
//      -> DECISION <n> allow=<0|1> drop=<0|1> learned=<slot hits>
//   1 index valid is_ipv6 ip                                     (rule write, hex)
//      -> WROTE slot=<index> valid=<0|1>

module live_tb;

    reg clk = 0;
    reg reset = 1;
    reg packet_valid = 0;

    reg          is_ipv6 = 0;
    reg [127:0]  source_ip = 0;
    reg [127:0]  dest_ip = 0;
    reg [15:0]   dest_port = 0;
    reg [7:0]    protocol = 0;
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

    integer fd, code, n;
    reg [7:0]   op;
    reg [7:0]   v6_in, syn_in, idx_in, valid_in;
    reg [127:0] src_in, dst_in;
    reg [7:0]   proto_in;
    reg [15:0]  port_in;

    initial begin
        fd = $fopen("/dev/stdin", "r");
        n = 0;
        #12 reset = 0;
        $display("READY");
        $fflush;
        while (!$feof(fd)) begin
            code = $fscanf(fd, "%h", op);
            if (code == 1 && op == 0) begin
                code = $fscanf(fd, "%h %h %h %h %h %h", v6_in, src_in, dst_in, proto_in, syn_in, port_in);
                @(negedge clk);
                is_ipv6   = v6_in[0];
                source_ip = src_in;
                dest_ip   = dst_in;
                protocol  = proto_in;
                tcp_syn   = syn_in[0];
                dest_port = port_in;
                packet_valid = 1;
                #4;   // decision is combinational: read it before the clock edge
                $display("DECISION %0d allow=%b drop=%b learned=%b", n, allow, drop, uut.slot_hit);
                $fflush;
                n = n + 1;
                @(posedge clk);
                @(negedge clk);
                packet_valid = 0;
            end
            else if (code == 1 && op == 1) begin
                code = $fscanf(fd, "%h %h %h %h", idx_in, valid_in, v6_in, src_in);
                @(negedge clk);
                rule_we      = 1;
                rule_index   = idx_in[1:0];
                rule_valid   = valid_in[0];
                rule_is_ipv6 = v6_in[0];
                rule_ip      = src_in;
                @(posedge clk);   // the slot register loads here
                @(negedge clk);
                rule_we = 0;
                $display("WROTE slot=%0d valid=%0d", idx_in[1:0], valid_in[0]);
                $fflush;
            end
        end
        $finish;
    end

endmodule
