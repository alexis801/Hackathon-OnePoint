import java.security.MessageDigest;

class Hash {
    byte[] hacher(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        return md.digest(password.getBytes());
    }
}
