interface Response {
  type: string;
  status: number;
  ok: boolean;
  statusText: string;
  body: Uint8Array;
}

export interface RequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string | Uint8Array;
}

async function request(url: string, options: RequestOptions = {}): Promise<Response> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open(options.method?.toUpperCase() ?? "GET", url, true);
    xhr.responseType = "arraybuffer";

    if (options.headers) {
      for (const x of Object.keys(options.headers)) {
        xhr.setRequestHeader(x, options.headers[x]);
      }
    }

    xhr.onload = () => {
      const body = xhr.response;

      resolve({
        type: "default",
        status: xhr.status,
        statusText: xhr.statusText,
        ok: xhr.status >= 200 && xhr.status < 300,
        body,
      });
    };

    xhr.onerror = () => {
      setTimeout(() => reject(new TypeError("Network request failed")), 0);
    };

    xhr.ontimeout = () => {
      setTimeout(() => reject(new TypeError("Network request failed")), 0);
    };

    xhr.onabort = () => {
      setTimeout(() => reject(new DOMException("Aborted", "AbortError")), 0);
    };

    xhr.send(options.body as XMLHttpRequestBodyInit);
  });
}

async function requestNode(url: string, options: RequestOptions = {}): Promise<Response> {
  const response = await fetch(url, options as RequestInit);
  const ret = {
    type: "default",
    status: response.status,
    statusText: response.statusText,
    ok: response.ok,
    body: new Uint8Array(await response.arrayBuffer()),
  };
  return ret;
}

export default ((typeof global === "undefined") || (global as any).XMLHttpRequest) ? request : requestNode;
