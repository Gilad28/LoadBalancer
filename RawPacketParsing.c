#include <stdio.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <pcap.h>
#include <netdb.h>


struct __attribute__((packed)) myheader {
    uint8_t dstBuff[6];
    uint8_t srcBuff[6];
    uint16_t ethTyp;
}; 

struct __attribute__((packed)) ipHeader {
    uint8_t hLength;
    uint8_t typeSrv;
    uint16_t totLength;
    uint16_t ident;
    uint16_t flag;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t headchecksum;
    uint32_t srcIPaddr;
    uint32_t destIPaddr;
}; 

struct __attribute__((packed)) udpHeader {
    uint16_t srcPort;
    uint16_t destPort;
    uint16_t length;
    uint16_t checksum;
};

struct __attribute__((packed)) tcpHeader {
    uint16_t srcPort;
    uint16_t destPort;
    uint32_t seqNum;
    uint32_t ackNum;
    uint8_t  dataOffset; 
    uint8_t  flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgentPtr;
};

int main()
{
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;

    struct pcap_pkthdr header;

    handle = pcap_open_live("en0", 65535, 1, 1000, errbuf);

    while(1)
    {
        const uint8_t *packet = pcap_next(handle, &header);    

        if (packet == NULL) 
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

        struct sockaddr_in sa;
        char host[NI_MAXHOST];

        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = parsed_ip->srcIPaddr;

        

        int res = getnameinfo((struct sockaddr *)&sa, sizeof(sa), host, sizeof(host), NULL, 0, NI_NAMEREQD);

        uint8_t *ip_ptr = (uint8_t *)&parsed_ip->srcIPaddr;

        uint8_t *dip_ptr = (uint8_t *)&parsed_ip->destIPaddr;

        if (res == 0)
        {
            printf("Device Name: %s\n", host);
        }

        if(parsed_ip->protocol == 17)
        {
            printf("UDP PACKET\n");
            const uint8_t *udp_start = ip_start + sizeof(struct ipHeader);
            struct udpHeader *parsed_udp = (struct udpHeader *) udp_start;
            printf("Source Port: %d | Destination Port: %d\n", ntohs(parsed_udp->srcPort), ntohs(parsed_udp->destPort));
        }
        if (parsed_ip->protocol == 6)
        {
            printf("TCP PACKET\n");
            const uint8_t *tcp_start = ip_start + sizeof(struct ipHeader);
            struct tcpHeader *parsed_tcp = (struct tcpHeader *) tcp_start;

            printf("Source Port: %d | Destination Port: %d\n", ntohs(parsed_tcp->srcPort), ntohs(parsed_tcp->destPort));
        }

        printf("destination MAC:");
        for(int i = 0; i < 6; ++i)
        {
            printf("%02x:", parsed_header->dstBuff[i]);
        }

        printf("\nSource MAC: ");
        for(int i = 0; i < 6; ++i)
        {
            printf("%02x:", parsed_header->srcBuff[i]);
        }

        printf("\nEther Type: %04x\n", ntohs(parsed_header->ethTyp));

        printf("Protocol: %02x \n", parsed_ip->protocol);


        printf("Source IP: %d.%d.%d.%d\n", ip_ptr[0], ip_ptr[1], ip_ptr[2], ip_ptr[3]);

        printf("Destination IP: %d.%d.%d.%d\n", dip_ptr[0], dip_ptr[1], dip_ptr[2], dip_ptr[3]);

        printf("--------------\n");

    }

    return 0;
}