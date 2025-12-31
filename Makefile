# Makefile for C-Shark packet sniffer
# compile with: make
# clean with: make clean

CC = gcc
CFLAGS = -Wall -Wextra -g -std=c99
LIBS = -lpcap
TARGET = c-shark
SOURCES = c-shark.c

$(TARGET): $(SOURCES)
	$(CC) $(CFLAGS) -o $(TARGET) $(SOURCES) $(LIBS)

clean:
	rm -f $(TARGET)

install: $(TARGET)
	sudo cp $(TARGET) /usr/local/bin/

uninstall:
	sudo rm -f /usr/local/bin/$(TARGET)

test: $(TARGET)
	@echo "Testing C-Shark compilation..."
	@./$(TARGET) --help || echo "Compiled successfully. Run with sudo ./$(TARGET)"

.PHONY: clean install uninstall test
