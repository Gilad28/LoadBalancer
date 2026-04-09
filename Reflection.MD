# EA2

## Overview
For this project I learned low level network programming by build a loadbalancer in c. My program intercepts network traffic and dynamically rewrites the network and datalink headers to move the traffic across two servers using a round robin algoirthm.

## Why
My goal was to build a packet parser to understand how networks work better for my interview at F5. Although that was fairly easy so to understand further I decided to manipulate the packets to understand how it all works better than just reading them.

## Technical decisions
- I decided to use libpcap instead of raw sockets because it let me work directly wit hthe raw ethernet frames.
- To do make a load balancerI had to create a NAT which identified the traffic meant for my IP and rewrite the `destIPaddr` variable in the ip headerto one of my servers
- Checksum corrector if I changed the IP addr and the TTL without updating the checksum it will be rejected by the next router so I created an agortihm to fix that

## Connection to the Course
This project covered topics we are currently covering such as memory management or what my group is doing which is a multiclient chat server.

## Growth
Alot of bugs and issues came when I did this project. I had alot of macOS environemnt issues (making sure the compiler linked the -lpcap library) I also had many issues with the syntax of how to write everything but the documentation and googling helped me figure it out

If I had to expand this project I would create persistent sessions which would make me have to update the round robin algorithm