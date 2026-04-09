
#ifndef RawPacketParsing_h
#define RawPacketParsing_h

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

struct route_entry {
    uint32_t dest_network;   // The destination IP
    uint32_t netmask;        // To check if the IP matches this route
    uint8_t  next_hop_mac[6]; // The MAC address of the NEXT router/device
    char     interface[10];  // e.g., "en0"
};

#endif