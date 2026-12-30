#include <assert.h>
#include <stddef.h>

static int read_element(const int *items, size_t length, size_t index, int *result) {
    if (index >= length) {
        return 0;
    }
    *result = items[index];
    return 1;
}

int main(void) {
    const int items[] = {42};
    int result = 0;
    assert(read_element(items, 1, 0, &result) == 1);
    assert(result == 42);
    assert(read_element(items, 1, 1, &result) == 0);
    assert(read_element(items, 0, 0, &result) == 0);
    return 0;
}
