CC = gcc
CFLAGS = -Wall -O2

all: vpn_client

vpn_client: vpn_client.c vpn_common.h
	$(CC) $(CFLAGS) -o vpn_client vpn_client.c -lcrypto

clean:
	rm -f vpn_client
