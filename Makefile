PS5_PAYLOAD_SDK ?= /opt/ps5-payload-sdk

CC      := $(PS5_PAYLOAD_SDK)/bin/prospero-clang
CFLAGS  := -Wall -O2
LDFLAGS := -lkernel

DAEMON_ELF     := cricket26_offline_daemon.elf
AUTOLAUNCH_ELF := cricket26_autolaunch.elf

all: $(DAEMON_ELF) $(AUTOLAUNCH_ELF)

$(DAEMON_ELF): src/daemon/main.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

$(AUTOLAUNCH_ELF): src/autolaunch/main.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

clean:
	rm -f $(DAEMON_ELF) $(AUTOLAUNCH_ELF)
