#include <stdio.h>
#include <stdlib.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <unistd.h>
#include "prf.h"

pid_t run_target(const char* programname, char** argv) {
    pid_t pid = fork();
    if (pid > 0) return pid;
    if (pid == 0) {
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0) exit(1);
        execv(programname, argv);
        exit(1);
    }
    return -1;
}

int main(int argc, char** argv) {
    unsigned long func_addr = strtol(argv[1], NULL, 16);
    pid_t child_pid = run_target(argv[2], &argv[2]);

    int wait_status;
    waitpid(child_pid, &wait_status, 0);

    // בדיקה האם הפונקציה מתחילה ב-push rbp (אופקוד 0x55) [cite: 40, 42]
    long orig_inst = ptrace(PTRACE_PEEKTEXT, child_pid, (void*)func_addr, NULL);
    if ((orig_inst & 0xFF) == PUSH_RBP_INST) {
        printf("PRF:: This function starts by pushing rbp\n");
    }

    int call_count = 0;
    int depth = 0;
    long trap_inst = (orig_inst & ~0xFF) | BREAK_INST;

    // שתילת Breakpoint בתחילת הפונקציה 
    ptrace(PTRACE_POKETEXT, child_pid, (void*)func_addr, (void*)trap_inst);
    ptrace(PTRACE_CONT, child_pid, NULL, NULL);

    while (waitpid(child_pid, &wait_status, 0) && !WIFEXITED(wait_status)) {
        struct user_regs_struct regs;
        ptrace(PTRACE_GETREGS, child_pid, NULL, &regs);

        // הגענו לתחילת הפונקציה (RIP נעצר בכתובת + 1)
        if (regs.rip == func_addr + 1) {
            depth++;
            if (depth == 1) {
                call_count++;
                
                // מציאת כתובת החזרה מהמחסנית ושמירת הפקודה המקורית שם
                unsigned long ret_addr = ptrace(PTRACE_PEEKTEXT, child_pid, (void*)regs.rsp, NULL);
                long ret_orig_inst = ptrace(PTRACE_PEEKTEXT, child_pid, (void*)ret_addr, NULL);
                ptrace(PTRACE_POKETEXT, child_pid, (void*)ret_addr, (void*)((ret_orig_inst & ~0xFF) | BREAK_INST));

                // הרצה עד שנחזור מכתובת החזרה
                ptrace(PTRACE_POKETEXT, child_pid, (void*)func_addr, (void*)orig_inst);
                regs.rip -= 1;
                ptrace(PTRACE_SETREGS, child_pid, NULL, &regs);
                
                int inner_stat;
                while (1) {
                    ptrace(PTRACE_CONT, child_pid, NULL, NULL);
                    waitpid(child_pid, &inner_stat, 0);
                    
                    struct user_regs_struct inner_regs;
                    ptrace(PTRACE_GETREGS, child_pid, NULL, &inner_regs);
                    
                    // אם הגענו שוב להתחלה (רקורסיה)
                    if (inner_regs.rip == func_addr + 1) {
                        depth++;
                        ptrace(PTRACE_POKETEXT, child_pid, (void*)func_addr, (void*)orig_inst);
                        inner_regs.rip -= 1;
                        ptrace(PTRACE_SETREGS, child_pid, NULL, &inner_regs);
                        ptrace(PTRACE_SINGLESTEP, child_pid, NULL, NULL);
                        waitpid(child_pid, &inner_stat, 0);
                        ptrace(PTRACE_POKETEXT, child_pid, (void*)func_addr, (void*)trap_inst);
                    } 
                    // אם הגענו לכתובת החזרה של הקריאה המקורית
                    else if (inner_regs.rip == ret_addr + 1) {
                        depth--;
                        if (depth == 0) {
                            printf("PRF:: run #%d returned with %lld\n", call_count, (long long)inner_regs.rax);                             ptrace(PTRACE_POKETEXT, child_pid, (void*)ret_addr, (void*)ret_orig_inst);
                            inner_regs.rip -= 1;
                            ptrace(PTRACE_SETREGS, child_pid, NULL, &inner_regs);
                            break;
                        }
                    }
                }
            }
            // החזרת ה-trap לתחילת הפונקציה לקריאה הבאה
            ptrace(PTRACE_POKETEXT, child_pid, (void*)func_addr, (void*)trap_inst);
        }
        ptrace(PTRACE_CONT, child_pid, NULL, NULL);
    }
    return 0;
}