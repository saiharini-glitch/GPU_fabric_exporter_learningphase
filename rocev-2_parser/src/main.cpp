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

    try{
        while(read_packet(file,info,packet)){
            cout<<"\n\n";
             total_frames++;
            cout<<"Frame "<<total_frames<<":"<<packet.size()<<" bytes\n";
            auto ethernet=parse_ethernet(packet);
            if(!ethernet){
                cout<<"Invalid ethernet header\n";
                continue;
            
            }
            cout<<"DEstination mac: ";
            for(auto byte: ethernet->destination_mac){
                cout<<hex<<setw(2)<<setfill('0')<<static_cast<int>(byte)<<":";
            }
            cout<<"\nSource mac: ";
            for(auto byte: ethernet->destination_mac){
                cout<<hex<<setw(2)<<setfill('0')<<static_cast<int>(byte)<<":";
            }
            cout<<"\nEthernet type:0x"<<hex<<ethernet->ethertype<<'\n';
            if(ethernet->ethertype==0x0800){
                cout<<"Protocol:IPv4\n";
            }
            else{
                cout<<"Protocol:Not IPv4\n";
                continue;
            }
            
            auto ipv4=parse_ipv4(packet,14);
            if(!ipv4){
                cout<<"Invalid IPv4 header\n";
                continue;
            }
            

            cout<<dec;
            cout<<"Version "<<static_cast<int>(ipv4->version)<<'\n';
            cout<<"IHL:"<<static_cast<int>(ipv4->ihl)<<'\n';
            cout<<"Header length:"<<static_cast<int>(ipv4->ihl)*4<<" bytes\n";
            cout<<"Total length:"<<ipv4->total_length<<'\n';
            cout<<"Protocol:"<<static_cast<int>(ipv4->protocol)<<'\n';


            cout<<"Source IP:";
            for(size_t i=0;i<4;i++){
                if(i!=0) cout<<".";
                cout<<static_cast<int>(ipv4->source_ip[i]);
            }

            cout<<"\nDestination IP: ";
            for(size_t i=0;i<4;i++){
                if(i!=0) cout<<".";
                cout<<static_cast<int>(ipv4->destination_ip[i]);
            }

            cout<<"\nECN:"<<static_cast<int>(ipv4->ecn);
            cout<<"\nCongestion Experienced:"<<(ipv4->congestion_experienced?"Yes":"No")<<'\n';

            cout<<"\n";
            if(ipv4->protocol!=17){
                cout<<"Not UDP\n";
                continue;
            }
            size_t udp_offset=14+ipv4->ihl*4;
            size_t ip_end_offset=14+ipv4->total_length;

            auto udp=parse_udp(packet,udp_offset,ip_end_offset);

            if(!udp){
                cout<<"Invalid UDP header\n";
                continue;
            }

            cout<<"Source port: "<<udp->source_port<<'\n';
            cout<<"Destination port: "<<udp->destination_port<<'\n';
            cout<<"UDP length: "<<udp->length<<'\n';
            cout<<"Checksum: "<<udp->checksum<<'\n';

            if(udp->destination_port!=4791){
                cout<<"Not RoCEv2 traffic\n";
                continue;
            }

            cout<<"RoCEv2 traffic detected\n";
            size_t bth_offset=udp_offset+8;
            size_t udp_end_offset=udp_offset+udp->length;

            auto bth=parse_bth(packet,bth_offset,udp_end_offset);

            if(!bth){
                cout<<"Invalid or incomplete BTH header\n";
                continue;
            }

            cout<<"OpCode: 0x"<<hex<<static_cast<int>(bth->opcode)<<'\n';
            cout<<"Operation: "<<opcodename(bth->opcode)<<endl;
            cout<<"P_Key: 0x"<<hex<<bth->pkey<<'\n';
            cout<<"Destination QP: 0x"<<hex<<bth->destination_qp<<'\n';
            cout<<"PSN: 0x"<<hex<<bth->psn<<'\n';
            cout<<dec;
        }   
    }

    catch(const exception& e){
        cerr<<"PCAP reading error"<<e.what()<<"\n";
        return 1;
    }

    cout<<"\nTotal frames read:"<<total_frames<<"\n";
    return 0;
}