CC = gcc
CFLAGS = -Wall -Wextra -g
SRC = main.c trie.c queue.c aho.c hashtable.c behavior.c alerts.c heap.c analyzer.c report.c
OBJ = $(SRC:.c=.o)

ids: $(OBJ)
	$(CC) $(CFLAGS) -o ids $(OBJ)

%.o: %.c $(wildcard *.h)
	$(CC) $(CFLAGS) -c $< -o $@

# Build with memory-error checking (use this while testing)
debug:
	$(CC) $(CFLAGS) -fsanitize=address,undefined -o ids_debug $(SRC)

clean:
	rm -f $(OBJ) ids ids_debug report.csv
