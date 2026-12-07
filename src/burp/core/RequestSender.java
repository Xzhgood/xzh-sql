package burp.core;

import burp.PluginState;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

/**
 * 带超时与重试的请求发送（Montoya）
 *
 *  - 每次请求带 20 秒读超时（RequestOptions.withResponseTimeout）
 *  - 外面再套一层硬超时兜底：目标挂起、Burp 自己没按超时返回时，扫描线程不会被永久卡住
 *  - 空响应或发送失败重试一次
 *  - 同时在途的请求有上限；拿不到名额时限时等待后放弃，卡住的发送不会拖死扫描线程
 */
public final class RequestSender {

    private RequestSender() {
    }

    private static final long TIMEOUT_MS = 20000;
    private static final long HARD_TIMEOUT_MS = TIMEOUT_MS + 10000;
    /** 总尝试次数 */
    private static final int ATTEMPTS = 2;
    private static final int MAX_IN_FLIGHT = 8;

    private static final Semaphore IN_FLIGHT = new Semaphore(MAX_IN_FLIGHT);

    /** 发送线程池；插件卸载后会被关掉，再次加载时重新建一个（static 状态在同一个 Burp 进程里可能被复用） */
    private static volatile ThreadPoolExecutor pool = newPool();

    private static ThreadPoolExecutor newPool() {
        return new ThreadPoolExecutor(0, MAX_IN_FLIGHT * 2, 60L, TimeUnit.SECONDS,
                new LinkedBlockingQueue<Runnable>(), new ThreadFactory() {
            private final AtomicInteger seq = new AtomicInteger(0);

            @Override
            public Thread newThread(Runnable r) {
                Thread t = new Thread(r, "xzh-sql-send-" + seq.getAndIncrement());
                t.setDaemon(true);
                return t;
            }
        });
    }

    private static ThreadPoolExecutor pool() {
        ThreadPoolExecutor p = pool;
        if (p.isShutdown()) {
            synchronized (RequestSender.class) {
                p = pool;
                if (p.isShutdown()) {
                    p = newPool();
                    pool = p;
                }
            }
        }
        return p;
    }

    /** 插件卸载时调用：停掉发送线程 */
    public static void shutdown() {
        pool.shutdownNow();
    }

    // ---- 全局限速 ----

    /** 下一个可用的发送时刻（毫秒时间戳）；nextSlotMs 的读写都在 RequestSender.class 锁内 */
    private static long nextSlotMs = 0;

    /**
     * 全局限速：开启限速时，所有扫描线程在这里排队，全局每 rateDelayMs 毫秒放行一条请求。
     * 必须在计时之外调用——时间盲注靠发包前后的差值判定，限速的等待不能算进 elapsedMs。
     * @param cancelled 等待期间每 100ms 问一次；扫描被手动停止时立即放弃，不让停止按钮干等
     * @return false 表示等待期间被手动停止，这次请求不要发了
     */
    public static boolean awaitSendSlot(PluginState state, BooleanSupplier cancelled) {
        if (!state.rateLimitOn) {
            return true;
        }
        long interval = state.rateDelayMs;
        if (interval <= 0) {
            return true;
        }
        while (true) {
            if (cancelled.getAsBoolean()) {
                return false;
            }
            long now = System.currentTimeMillis();
            long wait;
            synchronized (RequestSender.class) {
                wait = nextSlotMs - now;
                if (wait <= 0) {
                    nextSlotMs = now + interval;
                    return true;
                }
            }
            try {
                Thread.sleep(Math.min(wait, 100)); // 小步等：停止开关能及时生效
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
    }

    /**
     * 发送请求
     * @return 带非空响应的请求/响应对；全部失败返回 null
     */
    public static HttpRequestResponse send(final Http http, final HttpService service, final byte[] request) {
        for (int attempt = 0; attempt < ATTEMPTS; attempt++) {
            if (Thread.currentThread().isInterrupted()) {
                return null;
            }
            HttpRequestResponse rr = once(http, service, request);
            if (rr != null) {
                return rr;
            }
            if (attempt < ATTEMPTS - 1) {
                try {
                    Thread.sleep(300);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return null;
                }
            }
        }
        return null;
    }

    private static HttpRequestResponse once(final Http http, final HttpService service, final byte[] request) {
        Future<HttpRequestResponse> future = null;
        boolean acquired = false;
        try {
            acquired = IN_FLIGHT.tryAcquire(HARD_TIMEOUT_MS, TimeUnit.MILLISECONDS);
            if (!acquired) {
                return null; // 在途名额被卡住的发送占满
            }
            final ByteArray bytes = ByteArray.byteArray(request);
            final HttpRequest req = service == null
                    ? HttpRequest.httpRequest(bytes)
                    : HttpRequest.httpRequest(service, bytes);
            final RequestOptions options = RequestOptions.requestOptions().withResponseTimeout(TIMEOUT_MS);
            future = pool().submit(() -> http.sendRequest(req, options));
            HttpRequestResponse rr = future.get(HARD_TIMEOUT_MS, TimeUnit.MILLISECONDS);
            if (rr == null || !rr.hasResponse()) {
                return null;
            }
            HttpResponse resp = rr.response();
            if (resp == null || resp.toByteArray().length() == 0) {
                return null;
            }
            return rr;
        } catch (TimeoutException e) {
            if (future != null) {
                future.cancel(true);
            }
            return null;
        } catch (InterruptedException e) {
            if (future != null) {
                future.cancel(true);
            }
            Thread.currentThread().interrupt();
            return null;
        } catch (Exception e) {
            return null;
        } finally {
            if (acquired) {
                IN_FLIGHT.release();
            }
        }
    }
}
