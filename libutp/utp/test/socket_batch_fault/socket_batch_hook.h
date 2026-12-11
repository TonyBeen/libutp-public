#ifndef EULAR_UTP_TEST_SOCKET_BATCH_HOOK_H
#define EULAR_UTP_TEST_SOCKET_BATCH_HOOK_H

#include <stdbool.h>
#include <stdint.h>

#if defined(UTP_HAVE_SENDMMSG)
bool     utp_test_batch_hook_configure_sendmsg_error(int32_t native_socket, int32_t system_error, uint32_t count);
uint32_t utp_test_batch_hook_remaining_sendmsg_errors(void);
bool     utp_test_batch_hook_configure_partial_send(int32_t native_socket, uint32_t sent_count);
bool     utp_test_batch_hook_configure_send_error(int32_t native_socket, int32_t system_error, uint32_t count);
bool     utp_test_batch_hook_observe_send(int32_t native_socket);
uint32_t utp_test_batch_hook_intercept_count(void);
uint32_t utp_test_batch_hook_remaining_send_errors(void);
uint32_t utp_test_batch_hook_last_request_count(void);
uint32_t utp_test_batch_hook_send_call_count(void);
uint32_t utp_test_batch_hook_request_count(uint32_t index);
#endif
#if defined(UTP_HAVE_RECVMMSG)
bool     utp_test_batch_hook_configure_truncated_receive(int32_t native_socket);
uint32_t utp_test_batch_hook_truncated_receive_count(void);
#endif

#endif  // EULAR_UTP_TEST_SOCKET_BATCH_HOOK_H
