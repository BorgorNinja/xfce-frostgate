PREFIX ?= /usr/local
CC     ?= gcc
CFLAGS ?= -O2 -Wall -Wextra $(shell pkg-config --cflags gtk+-3.0 libxfce4ui-2 polkit-agent-1)
LDLIBS  = $(shell pkg-config --libs gtk+-3.0 libxfce4ui-2 polkit-agent-1)

BIN = xfce-polkit-agent-secure

all: $(BIN)

$(BIN): src/xfce-polkit-agent-secure.c
	$(CC) $(CFLAGS) -o $@ $< $(LDLIBS)

test: $(BIN)
	./$(BIN) --test

install: $(BIN)
	install -Dm755 $(BIN) $(DESTDIR)$(PREFIX)/bin/$(BIN)
	install -Dm644 xfce-polkit-secure.desktop \
		$(DESTDIR)$(PREFIX)/share/xdg/autostart/xfce-polkit-secure.desktop

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/$(BIN) \
	      $(DESTDIR)$(PREFIX)/share/xdg/autostart/xfce-polkit-secure.desktop

clean:
	rm -f $(BIN) xfce-admin-prompt-blur.png

.PHONY: all test install uninstall clean
