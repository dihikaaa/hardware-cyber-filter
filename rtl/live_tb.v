`timescale 1ns/1ps

// Live testbench: reads one packet header per line from standard input,
// presents it to the packet_filter RTL for one clock cycle, and prints the
// chip's decision. Driven by live_hw.py, which captures real packets.
//
// Input line (hex): is_ipv6 source_ip dest_ip protocol tcp_syn dest_port
// Output line:      DECISION <n> allow=<0|1> drop=<0|1> syn=<count> icmp=<count>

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

    wire allow, drop;

    packet_filter uut (
        .clk(clk), .reset(reset), .packet_valid(packet_valid),
        .is_ipv6(is_ipv6), .source_ip(source_ip), .dest_ip(dest_ip),
        .dest_port(dest_port), .protocol(protocol), .tcp_syn(tcp_syn),
        .allow(allow), .drop(drop)
    );

    always #5 clk = ~clk;

    integer fd, code, n;
    reg [7:0]   v6_in, syn_in;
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
            code = $fscanf(fd, "%h %h %h %h %h %h", v6_in, src_in, dst_in, proto_in, syn_in, port_in);
            if (code == 6) begin
                @(negedge clk);
                is_ipv6   = v6_in[0];
                source_ip = src_in;
                dest_ip   = dst_in;
                protocol  = proto_in;
                tcp_syn   = syn_in[0];
                dest_port = port_in;
                packet_valid = 1;
                #4;   // decision is combinational: read it before the clock edge
                $display("DECISION %0d allow=%b drop=%b syn=%0d icmp=%0d",
                         n, allow, drop, uut.syn_count, uut.icmp_count);
                $fflush;
                n = n + 1;
                @(posedge clk);   // counters update with this packet
                @(negedge clk);
                packet_valid = 0;
            end
        end
        $finish;
    end

endmodule
