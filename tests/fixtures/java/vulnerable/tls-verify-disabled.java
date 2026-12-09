import java.security.cert.X509Certificate;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSession;
import javax.net.ssl.X509TrustManager;
import org.apache.http.conn.ssl.NoopHostnameVerifier;

class TrustAll implements X509TrustManager {
    public void checkClientTrusted(X509Certificate[] chain, String authType) {}

    public void checkServerTrusted(X509Certificate[] chain, String authType) {} // expect: java/tls-verify-disabled

    public X509Certificate[] getAcceptedIssuers() {
        return new X509Certificate[0];
    }
}

class Hosts {
    void configure(HttpsURLConnection conn) {
        conn.setHostnameVerifier((hostname, session) -> true); // expect: java/tls-verify-disabled
    }

    Object noop() {
        return NoopHostnameVerifier.INSTANCE; // expect: java/tls-verify-disabled
    }

    public boolean verify(String hostname, SSLSession session) { // expect: java/tls-verify-disabled
        return true;
    }
}
