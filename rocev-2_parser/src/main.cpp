#include<iostream>
#include"pcap_reader.hpp"
#include<fstream>
#include<vector>
#include<exception>
#include <iomanip>
#include "ethernet_parser.hpp"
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
            }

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