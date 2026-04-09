#include "RawPacketParsing.h"
#include <stdlib.h>
#include <string.h>

uint16_t cal_checksum(uint16_t *addr, int len)
{
    uint32_t sum = 0;

    uint16_t *w = addr;

    while(len > 1)
    {
        sum += *w;

        w++;
        
        len -= 2;
    }

    sum = (sum & 0xFFFF) + (sum >> 16);

    return (uint16_t) ~sum;
}

int main()
{

    printf("hello\n");
    fflush(stdout);
    struct route_entry my_route;

    inet_pton(AF_INET, "192.168.1.1", &my_route.dest_network);

    uint32_t server_ips[2];
    inet_pton(AF_INET, "192.168.1.10", &server_ips[0]); // server A 
    inet_pton(AF_INET, "192.168.1.20", &server_ips[1]); // server B

    uint8_t server_macs[2][6] = {
        {0x0C, 0x6A, 0xC4, 0xE6, 0x81, 0x33}, // Server A
        {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}  // Server B
    };

    int current_server_index = 0;

    char errbuf[PCAP_ERRBUF_SIZE];

    pcap_t *handle;

    struct pcap_pkthdr header;

    handle = pcap_open_live("en0", 65535, 1, 1000, errbuf);
    if (handle == NULL)
    {
        fprintf(stderr, "pcap_open_live failed: %s\n", errbuf);
        return 1;
    }

    while(1)
    {
        const uint8_t *packet = pcap_next(handle, &header); 

        if(packet == NULL)
        {
            continue;
        }

        if (header.caplen < sizeof(struct myheader) + sizeof(struct ipHeader))
        {
            continue;
        }

         struct myheader *parsed_header = (struct myheader *)packet;

        if (ntohs(parsed_header->ethTyp) != 0x0800) 
        {
            continue; 
        }

        const uint8_t *ip_start = packet + sizeof(struct myheader);

        struct ipHeader *parsed_ip = (struct ipHeader *)ip_start;

        

        if(parsed_ip->destIPaddr == my_route.dest_network)
        {
            if(parsed_ip->ttl <= 1)
            {
                continue;
            }

            uint8_t *mutable_packet = (uint8_t *)malloc(header.caplen);
            if (mutable_packet == NULL)
            {
                continue;
            }

            memcpy(mutable_packet, packet, header.caplen);

            struct myheader *mutable_header = (struct myheader *)mutable_packet;
            struct ipHeader *mutable_ip = (struct ipHeader *)(mutable_packet + sizeof(struct myheader));

            mutable_ip->ttl--;
            mutable_ip->headchecksum = 0;
            mutable_ip->destIPaddr = server_ips[current_server_index];

            for(int i = 0; i < 6; ++i)
            {
                mutable_header->dstBuff[i] = server_macs[current_server_index][i];
            }

            mutable_ip->headchecksum = cal_checksum((uint16_t*)mutable_ip, 20);

            if (pcap_inject(handle, mutable_packet, header.caplen) == -1)
            {
                fprintf(stderr, "pcap_inject failed: %s\n", pcap_geterr(handle));
            }
            else
            {
                printf("successful sent to server %d\n", current_server_index);
            }

            free(mutable_packet);
            current_server_index = (current_server_index + 1) % 2;
        }
    }


    return 0;
} 