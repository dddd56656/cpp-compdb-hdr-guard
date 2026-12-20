#include "app.hpp"

int run_app() {
  return add_values(20, 22);
}

int main() {
  return run_app() == 42 ? 0 : 1;
}
