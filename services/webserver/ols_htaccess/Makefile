CXX ?= g++
CXXFLAGS ?= -O2 -Wall -Wextra -std=c++17
INCLUDES = -Iinclude
LIBS = -lcrypt

TARGET = w3p_htaccess.so
TEST_BIN = build/test_htaccess_engine

.PHONY: all clean test

all: $(TARGET)

$(TARGET): src/htaccess_engine.cpp src/w3p_htaccess.cpp src/htaccess_engine.hpp
	$(CXX) $(CXXFLAGS) -fPIC -shared $(INCLUDES) src/htaccess_engine.cpp src/w3p_htaccess.cpp -o $(TARGET) $(LIBS)

$(TEST_BIN): src/htaccess_engine.cpp tests/test_htaccess_engine.cpp src/htaccess_engine.hpp
	@mkdir -p build
	$(CXX) $(CXXFLAGS) $(INCLUDES) src/htaccess_engine.cpp tests/test_htaccess_engine.cpp -o $(TEST_BIN) $(LIBS)

test: $(TEST_BIN)
	./$(TEST_BIN)

clean:
	rm -rf build $(TARGET)
