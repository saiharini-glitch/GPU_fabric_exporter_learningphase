#include<iostream>
#include"pcap_reader.hpp"
#include<fstream>
#include<vector>
#include<exception>
#include <iomanip>
#include "ethernet_parser.hpp"
#include "ipv4_parser.hpp"
#include "udp_parser.hpp"
#include "bth_parser.hpp"

using namespace std;
int main(int argc,char* argv[]){
    if(argc!=2){
        cerr<<"Usage: bth_parser <path_to_pcap>\n";
        return 1;
    }

    ifstream file(argv[1],ios::binary);
    if(!file.is_open()){
        cerr<<"could not open pcap file\n";
        return 1;
    }

    Pcapinfo info{};
    if(!read_pcap_header(file,info)){
        return 1;
    }

    cout<<"Pcap file opened\n";

    cout<<"Byte order:"<<(info.little_endian?"Little Endian\n":"Big Endian\n");
    cout<<"Snaplen:"<<info.snaplen<<"\n";
    
    size_t total_frames=0;
    vector<uint8_t> packet;
    size_t valid_roce_packets=0;

    try{
        while(read_packet(file,info,packet)){
            cout<<"\n\n";
             total_frames++;
            cout<<"Frame "<<total_frames<<": "<<packet.size()<<" bytes\n";
            
            auto roce=parse_rocev2(
                packet.data(),
                packet.size()
            );
            
            if(!roce){
                cout<<"Not a valid RoCEv2 packet\n";
                continue;
            }
            valid_roce_packets++;

            cout<<"Source IP: ";

            for(int i=0;i<4;i++){
                if(i>0) cout<<".";
                cout<<(int)roce->source_ip[i];
            }

            cout<<" | Destination IP: ";

            for(int i=0;i<4;i++){
                if(i>0) cout<<".";
                cout<<(int)roce->destination_ip[i];
            }

            cout<<" | ECN Congestion Experienced: "<<(roce->ecn_ce?"Yes":"No");

            cout<<" | OpCode: 0x"<<hex<<(int)roce->opcode;

            cout<<" | Operation: "<<opcodename(roce->opcode);
            cout<<" | P_Key: 0x"<<roce->pkey;

            cout<<" | Destination QP: 0x"<<roce->dest_qp;

            cout<<" | PSN: 0x"<<roce->psn;

            cout<<dec<<"\n\n";

        }   
        int skipped_or_malformed_frames=total_frames-valid_roce_packets;

        cout<<"----------------------PACKET SUMMARY-------------------\n";
        cout<<"\n\nTotal frames read:"<<total_frames;
        cout<<"\nValid RoCEv2 packets:"<<valid_roce_packets;
        cout<<"\nSkipped/Malformed Frames:"<<skipped_or_malformed_frames;
    }

    catch(const exception& e){
        cerr<<"PCAP reading error"<<e.what()<<"\n";
        return 1;
    }

    
    return 0;
}