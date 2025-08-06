

typedef struct func_args
{
    int argc;
    char **argv;
    int return_code;
} func_args;

void cI_init(void) ;
void cI_main(void) ;
CI_CTX *cI_TLS_server_init(void);
CI_CTX *cI_TLS_client_init(void);

void benchmark_test(void *args);
void wolfcrypt_test(void *args);
void cI_TLS_client(void *ctx, func_args *args);
void cI_TLS_server(void *ctx, func_args *args);
