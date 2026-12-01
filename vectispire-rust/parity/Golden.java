// Golden vectors for the Rust parity tests, from the JDK's own AES-GCM and SHA-256 (the
// standards BouncyCastle implements for the Java control plane). Regenerate: java parity/Golden.java
import javax.crypto.Cipher;
import javax.crypto.spec.*;
import java.security.MessageDigest;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.time.*;
import java.time.format.*;

public class Golden {
    static String hex(byte[] b){StringBuilder s=new StringBuilder();for(byte x:b)s.append(String.format("%02x",x));return s.toString();}
    static String sha(String v) throws Exception {return hex(MessageDigest.getInstance("SHA-256").digest(v.getBytes(StandardCharsets.UTF_8)));}
    static String fields(String... f) throws Exception {StringBuilder j=new StringBuilder();for(int i=0;i<f.length;i++){if(i>0)j.append('\0');j.append(f[i]==null?"":f[i]);}return sha(j.toString());}
    public static void main(String[] a) throws Exception {
        byte[] key=new byte[32]; Arrays.fill(key,(byte)1);
        byte[] nonce=new byte[12];
        Cipher c=Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE,new SecretKeySpec(key,"AES"),new GCMParameterSpec(128,nonce));
        c.updateAAD("git_token:a:token".getBytes(StandardCharsets.UTF_8));
        byte[] out=c.doFinal("secret".getBytes(StandardCharsets.UTF_8));
        byte[] all=new byte[12+out.length]; System.arraycopy(out,0,all,12,out.length);
        System.out.println("SEALED v2:"+Base64.getEncoder().encodeToString(all));
        System.out.println("FINGERPRINT "+fields("repo:42","vulnerability","CVE-2024-1","pkg:npm/a","package-lock.json"));
        System.out.println("FINGERPRINT_UNICODE "+fields("container:7","secret","generic-api-key",null,"src/é/中文.env"));
        DateTimeFormatter f=new DateTimeFormatterBuilder().appendInstant(3).toFormatter();
        Instant t=Instant.parse("2026-01-01T00:00:01.123456Z");
        String ts=f.format(t);
        System.out.println("INSTANT "+ts);
        System.out.println("AUDIT "+fields(null,ts,"LOGIN_SUCCESS","1","alice",null,null,"a"));
    }
}
