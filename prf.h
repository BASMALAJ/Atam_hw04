#ifndef PRF_H
#define PRF_H

#include <sys/types.h>

/* אופקוד של פקודת העצירה (Trap) עבור x86-64 */
#define BREAK_INST 0xCC

/* אופקוד של push rbp */
#define PUSH_RBP_INST 0x55

/**
 * מריצה את תוכנית המטרה תחת מעקב ptrace.
 * @param programname שם קובץ ההרצה.
 * @param argv מערך הארגומנטים עבור התוכנית.
 * @return ה-PID של תהליך הבן שנוצר.
 */
pid_t run_target(const char* programname, char** argv);

#endif // PRF_H