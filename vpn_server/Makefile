CC = gcc
CFLAGS = -Wall -O2

all: vpn_server

vpn_server: vpn_server.c vpn_common.h
	$(CC) $(CFLAGS) -o vpn_server vpn_server.c -lcrypto

clean:
	rm -f vpn_server
