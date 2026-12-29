/* SPDX-License-Identifier: LicenseRef-MITNC-1.1
 * Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
 * Native fail-closed kernel. Protocol: exactly three ASCII flag bits plus LF.
 * Bit order: scope_violation, budget_exhausted, integrity_failure.
 */
#include <stdio.h>
#include <string.h>
int main(void) {
    char input[8] = {0};
    size_t n = fread(input, 1, sizeof input, stdin);
    if (n != 4 || input[3] != '\n') {
        puts("{\"allow\":false,\"reason\":\"invalid flags\"}");
        return 0;
    }
    for (size_t i = 0; i < 3; i++) {
        if (input[i] != '0' && input[i] != '1') {
            puts("{\"allow\":false,\"reason\":\"invalid flag\"}");
            return 0;
        }
    }
    if (memcmp(input, "000\n", 4) == 0)
        puts("{\"allow\":true,\"reason\":\"all three stop flags clear\"}");
    else
        puts("{\"allow\":false,\"reason\":\"one or more stop flags set\"}");
    return 0;
}
