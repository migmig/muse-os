/* threads.c — musl pthread demo for MuseOS 0.14.0.
 *
 * Unmodified musl 1.2.5 pthread on MuseOS: clone(CLONE_THREAD),
 * real futex wait queues, per-thread TLS. Checks, each printed
 * PASS/FAIL, exit code reflects the result:
 *   1. 4 workers compute partial sums in parallel, joined total
 *      exact; workers report gettid/sched_getcpu (parallelism
 *      evidence: distinct tids, CPUs seen printed).
 *   2. Mutex-protected shared counter under contention:
 *      4 threads x 25000 increments == 100000 exactly.
 *   3. Condvar producer/consumer: 100 items in order, checksum.
 *   4. __thread TLS isolation: each thread sees only its own value.
 *   5. Barrier: all 4 threads arrive before any proceeds.
 *   6. Negative/boundary: trylock on a locked mutex returns
 *      EBUSY; pthread_cond_timedwait on an unsignalled condvar
 *      returns ETIMEDOUT instead of hanging; a detached thread
 *      runs to completion without join. (Joining a detached or
 *      already-joined thread is UB; musl crashes on it, so it is
 *      not tested.)
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <sched.h>
#include <sys/syscall.h>

static int checks, passed;
#define CHECK(cond, ...) do { \
    checks++; \
    if (cond) { passed++; printf("PASS: "); printf(__VA_ARGS__); printf("\n"); } \
    else { printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

#define NWORK 4

/* 1. parallel partial sums */
static long partial[NWORK];
static int worker_tid[NWORK];
static int worker_cpu[NWORK];
static pthread_barrier_t start_barrier;

static void *sum_worker(void *arg)
{
    long idx = (long)arg;
    worker_tid[idx] = (int)syscall(SYS_gettid);
    worker_cpu[idx] = sched_getcpu();
    /* All four alive at once: tids must differ, and the CPU
     * sample is taken while they really run in parallel. */
    pthread_barrier_wait(&start_barrier);
    long s = 0;
    for (long i = idx * 25000 + 1; i <= (idx + 1) * 25000; i++)
        s += i;
    partial[idx] = s;
    return (void *)(idx + 100);
}

/* 2. mutex counter */
static pthread_mutex_t counter_lock = PTHREAD_MUTEX_INITIALIZER;
static long shared_counter;

static void *counter_worker(void *arg)
{
    (void)arg;
    for (int i = 0; i < 25000; i++) {
        pthread_mutex_lock(&counter_lock);
        shared_counter++;
        pthread_mutex_unlock(&counter_lock);
    }
    return NULL;
}

/* 3. condvar producer/consumer */
#define NITEMS 100
static pthread_mutex_t q_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t q_cond = PTHREAD_COND_INITIALIZER;
static int q_buf[8];
static int q_head, q_tail, q_count;
static long consumed_sum;
static int consumed_order_ok = 1;

static void *producer(void *arg)
{
    (void)arg;
    for (int i = 1; i <= NITEMS; i++) {
        pthread_mutex_lock(&q_lock);
        while (q_count == 8)
            pthread_cond_wait(&q_cond, &q_lock);
        q_buf[q_tail] = i;
        q_tail = (q_tail + 1) % 8;
        q_count++;
        pthread_cond_signal(&q_cond);
        pthread_mutex_unlock(&q_lock);
    }
    return NULL;
}

static void *consumer(void *arg)
{
    (void)arg;
    int expect = 1;
    for (int i = 0; i < NITEMS; i++) {
        pthread_mutex_lock(&q_lock);
        while (q_count == 0)
            pthread_cond_wait(&q_cond, &q_lock);
        int v = q_buf[q_head];
        q_head = (q_head + 1) % 8;
        q_count--;
        pthread_cond_signal(&q_cond);
        pthread_mutex_unlock(&q_lock);
        if (v != expect)
            consumed_order_ok = 0;
        expect++;
        consumed_sum += v;
    }
    return NULL;
}

/* 4. TLS isolation */
static __thread int tls_value = 7;
static int tls_seen[NWORK];

static void *tls_worker(void *arg)
{
    long idx = (long)arg;
    tls_value = 1000 + (int)idx;
    sched_yield();
    tls_seen[idx] = tls_value;
    return NULL;
}

/* 5. barrier */
static pthread_barrier_t barrier;
static int barrier_stage[NWORK];
static int barrier_violations;

static void *barrier_worker(void *arg)
{
    long idx = (long)arg;
    barrier_stage[idx] = 1;
    pthread_barrier_wait(&barrier);
    for (int i = 0; i < NWORK; i++)
        if (barrier_stage[i] != 1)
            barrier_violations++;
    return NULL;
}

/* 6a. detached worker: blocks until released by main */
static pthread_mutex_t release_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t release_cond = PTHREAD_COND_INITIALIZER;
static int released;
static volatile int detached_done;

static void *detached_worker(void *arg)
{
    (void)arg;
    pthread_mutex_lock(&release_lock);
    while (!released)
        pthread_cond_wait(&release_cond, &release_lock);
    pthread_mutex_unlock(&release_lock);
    detached_done = 1;
    return NULL;
}

int main(void)
{
    pthread_t th[NWORK];
    printf("threads: musl pthread on MuseOS (pid %d)\n", (int)getpid());

    /* 1. create/join + parallel sum */
    pthread_barrier_init(&start_barrier, NULL, NWORK);
    for (long i = 0; i < NWORK; i++)
        CHECK(pthread_create(&th[i], NULL, sum_worker, (void *)i) == 0,
              "pthread_create worker %ld", i);
    long total = 0;
    int join_ok = 1, retval_ok = 1;
    for (int i = 0; i < NWORK; i++) {
        void *ret = NULL;
        if (pthread_join(th[i], &ret) != 0)
            join_ok = 0;
        if (ret != (void *)(long)(i + 100))
            retval_ok = 0;
        total += partial[i];
    }
    CHECK(join_ok, "pthread_join all workers");
    CHECK(retval_ok, "join return values");
    CHECK(total == 100000L * 100001L / 2,
          "parallel sum 1..100000 = %ld", total);
    int tids_distinct = 1;
    for (int i = 0; i < NWORK; i++)
        for (int j = i + 1; j < NWORK; j++)
            if (worker_tid[i] == worker_tid[j])
                tids_distinct = 0;
    printf("workers: tids %d %d %d %d, cpus %d %d %d %d\n",
           worker_tid[0], worker_tid[1], worker_tid[2], worker_tid[3],
           worker_cpu[0], worker_cpu[1], worker_cpu[2], worker_cpu[3]);
    CHECK(tids_distinct && worker_tid[0] > 0, "distinct worker tids");

    /* 6a. detached thread runs to completion without join, and
     * trylock on a held mutex fails with EBUSY instead of
     * blocking. The detached worker blocks until released so the
     * trylock contention is deterministic. */
    {
        pthread_t dt;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        int rc = pthread_create(&dt, &attr, detached_worker, NULL);
        pthread_attr_destroy(&attr);
        CHECK(rc == 0, "pthread_create detached");
        pthread_mutex_lock(&release_lock);
        int tl = pthread_mutex_trylock(&release_lock);
        CHECK(tl == EBUSY, "trylock held mutex rc=%d (want EBUSY=%d)",
              tl, EBUSY);
        released = 1;
        pthread_cond_signal(&release_cond);
        pthread_mutex_unlock(&release_lock);
        while (!detached_done)
            sched_yield();
        CHECK(detached_done == 1, "detached thread completed");
    }

    /* 2. mutex counter */
    for (int i = 0; i < NWORK; i++)
        pthread_create(&th[i], NULL, counter_worker, NULL);
    for (int i = 0; i < NWORK; i++)
        pthread_join(th[i], NULL);
    CHECK(shared_counter == 100000,
          "mutex counter 4x25000 = %ld (want 100000)", shared_counter);

    /* 3. condvar producer/consumer */
    pthread_t prod, cons;
    pthread_create(&cons, NULL, consumer, NULL);
    pthread_create(&prod, NULL, producer, NULL);
    pthread_join(prod, NULL);
    pthread_join(cons, NULL);
    CHECK(consumed_order_ok, "condvar items consumed in order 1..%d", NITEMS);
    CHECK(consumed_sum == NITEMS * (NITEMS + 1) / 2,
          "condvar checksum = %ld", consumed_sum);

    /* 4. TLS isolation */
    for (long i = 0; i < NWORK; i++)
        pthread_create(&th[i], NULL, tls_worker, (void *)i);
    for (int i = 0; i < NWORK; i++)
        pthread_join(th[i], NULL);
    int tls_ok = (tls_value == 7);
    for (int i = 0; i < NWORK; i++)
        if (tls_seen[i] != 1000 + i)
            tls_ok = 0;
    CHECK(tls_ok, "__thread TLS isolated per thread (main still 7)");

    /* 5. barrier */
    pthread_barrier_init(&barrier, NULL, NWORK);
    for (long i = 0; i < NWORK; i++)
        pthread_create(&th[i], NULL, barrier_worker, (void *)i);
    for (int i = 0; i < NWORK; i++)
        pthread_join(th[i], NULL);
    pthread_barrier_destroy(&barrier);
    CHECK(barrier_violations == 0, "barrier released all %d together", NWORK);

    /* 6b. timedwait timeout: no signal ever comes */
    pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t c = PTHREAD_COND_INITIALIZER;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_nsec += 200 * 1000 * 1000;
    if (ts.tv_nsec >= 1000000000) {
        ts.tv_sec++;
        ts.tv_nsec -= 1000000000;
    }
    pthread_mutex_lock(&m);
    int tw = pthread_cond_timedwait(&c, &m, &ts);
    pthread_mutex_unlock(&m);
    CHECK(tw == ETIMEDOUT, "cond_timedwait timeout rc=%d (want ETIMEDOUT=%d)",
          tw, ETIMEDOUT);

    printf("threads: %d/%d checks passed\n", passed, checks);
    return passed == checks ? 0 : 1;
}
