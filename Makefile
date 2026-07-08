CC ?= gcc

CFLAGS ?= -std=c11 -O2 -g -Wall -Wextra
PKG_CFLAGS := $(shell pkg-config --cflags libpcap libndpi)
PKG_LIBS := $(shell pkg-config --libs libpcap libndpi)

TARGET := ndpi_pcap_logger
SRC := src/main.c

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(PKG_CFLAGS) -o $@ $< $(PKG_LIBS)

clean:
	rm -f $(TARGET)