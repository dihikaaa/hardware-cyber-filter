// Feeds the Python test vectors (packets.hex) into the chip in order and
// compares the drop decision with golden_filter.py (expected.txt).
module tb;
  reg clk=0, reset=1, packet_valid=0;
  reg is_ipv6, tcp_syn; reg [127:0] source_ip, dest_ip; reg [15:0] dest_port; reg [7:0] protocol;
  wire allow, drop;
  packet_filter uut(.clk(clk),.reset(reset),.packet_valid(packet_valid),.is_ipv6(is_ipv6),
    .source_ip(source_ip),.dest_ip(dest_ip),.dest_port(dest_port),.protocol(protocol),
    .tcp_syn(tcp_syn),.allow(allow),.drop(drop));
  reg [287:0] pk [0:43]; reg ex [0:43]; integer i, n, bad;
  always #5 clk = ~clk;
  initial begin
    $readmemh("software/data/packets.hex", pk);
    $readmemb("software/data/expected.txt", ex);
    n = 44; bad = 0;
    #12 reset = 0;
    for (i = 0; i < n; i = i + 1) begin
      @(negedge clk);
      {source_ip, dest_ip, protocol} = pk[i][287:24];
      tcp_syn = pk[i][16]; is_ipv6 = pk[i][17]; dest_port = pk[i][15:0];
      packet_valid = 1; #1;
      if (drop !== ex[i]) begin bad = bad + 1; $display("MISMATCH %0d hw drop=%b python=%b", i, drop, ex[i]); end
    end
    $display("%0d/%0d vectors match", n - bad, n); $finish;
  end
endmodule
