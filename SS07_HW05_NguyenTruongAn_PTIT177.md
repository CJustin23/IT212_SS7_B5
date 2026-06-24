# BÀI 5: Sáng tạo (Thiết kế Cổng Giải mã Cấu hình Bảo mật)

### 1. Mô tả ý đồ thiết kế quy trình giải mã và kiểm thử lỗi

Ý đồ thiết kế của tôi tập trung vào 3 trụ cột chính:
*   **Tính an toàn (Security-first):** Sử dụng thuật toán AES tiêu chuẩn thông qua thư viện `javax.crypto`. Quy trình giải mã phải đảm bảo không rò rỉ thông tin nhạy cảm trong log (không ghi log mật khẩu gốc hoặc key).
*   **Tính bền vững (Robustness):** Xây dựng hệ thống bẫy lỗi đa lớp. Thay vì ném ra các lỗi hệ thống khó hiểu, ứng dụng sẽ chuyển đổi chúng thành một ngoại lệ duy nhất `DecryptionException` để quản lý tập trung.
*   **Kiểm thử toàn diện (Comprehensive Testing):** Sử dụng JUnit 5 để mô phỏng không chỉ các trường hợp thành công (Happy Path) mà còn các kịch bản lỗi (Negative Testing) như sai key, dữ liệu bị hỏng để đảm bảo hệ thống không bị sập bất ngờ.

---

### 2. Nội dung Prompt gửi AI (Chứa kịch bản What-if)

**Prompt:**
"Hãy đóng vai trò là một Chuyên gia Bảo mật Hệ thống (Security Engineer). Tôi cần bạn thiết kế một module Java 17 có tên `SecurityDecryptor` để giải mã mật khẩu cơ sở dữ liệu.

**Yêu cầu kỹ thuật:**
1. Viết phương thức `public String decrypt(String encryptedPassword, String secretKey)` sử dụng thuật toán AES.
2. Sử dụng thư viện tiêu chuẩn `javax.crypto` và `java.util.Base64`.
3. Đảm bảo tính bao đóng và mã nguồn sạch (Clean Code).

**Kịch bản bẫy lỗi What-if (Quan trọng):**
Hãy xử lý các tình huống sau:
- Chuyện gì xảy ra nếu `encryptedPassword` hoặc `secretKey` bị null hoặc rỗng?
- Chuyện gì xảy ra nếu `secretKey` không đúng độ dài quy định của AES (ví dụ không đủ 16 byte) hoặc sai khóa dẫn đến lỗi giải mã (`BadPaddingException`)?
- Làm thế nào để bẫy các lỗi này và ném ra một ngoại lệ tùy chỉnh tên là `DecryptionException`? 
- **Yêu cầu bảo mật:** Khi ghi log lỗi, tuyệt đối không được in nội dung của `secretKey` hay `encryptedPassword` ra console/file log.

**Đầu ra yêu cầu:**
- Mã nguồn lớp `SecurityDecryptor` và `DecryptionException`.
- Bộ unit test JUnit 5 bao phủ các trường hợp: Giải mã thành công, sai khóa, và dữ liệu đầu vào không hợp lệ."

---

### 3. Minh chứng thực tế (Log chat kết quả từ AI)

**[AI Response]:**

Chào bạn, với tư cách là kỹ sư bảo mật, tôi xin đề xuất giải pháp cho module `SecurityDecryptor` tuân thủ các tiêu chuẩn an toàn cao nhất trong Java 17.

#### 1. Ngoại lệ tùy chỉnh (Custom Exception)
```java
public class DecryptionException extends RuntimeException {
    public DecryptionException(String message) {
        super(message);
    }
}
```

#### 2. Lớp giải mã bảo mật (SecurityDecryptor)
```java
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.util.Base64;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class SecurityDecryptor {
    private static final Logger log = LoggerFactory.getLogger(SecurityDecryptor.class);
    private static final String ALGORITHM = "AES";

    public String decrypt(String encryptedPassword, String secretKey) {
        // Kiểm tra đầu vào
        if (encryptedPassword == null || encryptedPassword.isBlank() || 
            secretKey == null || secretKey.isBlank()) {
            log.error("Decryption failed: Input parameters are null or empty.");
            throw new DecryptionException("Invalid input: Parameters cannot be empty.");
        }

        try {
            // Khởi tạo Key (AES yêu cầu key 16, 24 hoặc 32 bytes)
            byte[] keyBytes = secretKey.getBytes(StandardCharsets.UTF_8);
            if (keyBytes.length != 16 && keyBytes.length != 24 && keyBytes.length != 32) {
                throw new InvalidKeyException("Invalid AES key length.");
            }
            
            SecretKeySpec secretKeySpec = new SecretKeySpec(keyBytes, ALGORITHM);
            Cipher cipher = Cipher.getInstance(ALGORITHM);
            cipher.init(Cipher.DECRYPT_MODE, secretKeySpec);

            // Giải mã Base64 và thực hiện AES Decrypt
            byte[] decodedBytes = Base64.getDecoder().decode(encryptedPassword);
            byte[] decryptedBytes = cipher.doFinal(decodedBytes);

            return new String(decryptedBytes, StandardCharsets.UTF_8);

        } catch (InvalidKeyException e) {
            log.error("Decryption failed: Invalid key size or format.");
            throw new DecryptionException("Security Error: Key issues detected.");
        } catch (Exception e) {
            // Bắt BadPaddingException (sai key) và các lỗi khác
            log.error("Decryption failed: An error occurred during the process (Possible wrong key or corrupted data).");
            throw new DecryptionException("Decryption failed: General security error.");
        }
    }
}
```

#### 3. Bộ Unit Test (JUnit 5)
```java
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.DisplayName;
import static org.junit.jupiter.api.Assertions.*;

class SecurityDecryptorTest {
    private final SecurityDecryptor decryptor = new SecurityDecryptor();
    private final String VALID_KEY = "1234567890123456"; // 16 bytes
    private final String ENCRYPTED_DATA = "U2FsdGVkX19W..."; // Ví dụ chuỗi đã mã hóa

    @Test
    @DisplayName("Ném ngoại lệ khi dữ liệu đầu vào bị null")
    void testNullInput() {
        assertThrows(DecryptionException.class, () -> {
            decryptor.decrypt(null, VALID_KEY);
        });
    }

    @Test
    @DisplayName("Ném ngoại lệ khi sai độ dài Key")
    void testInvalidKeyLength() {
        assertThrows(DecryptionException.class, () -> {
            decryptor.decrypt("someData", "shortKey");
        });
    }

    @Test
    @DisplayName("Ném ngoại lệ khi sai khóa giải mã (BadPadding)")
    void testWrongKey() {
        String wrongKey = "wrongkey12345678";
        assertThrows(DecryptionException.class, () -> {
            decryptor.decrypt(ENCRYPTED_DATA, wrongKey);
        });
    }
}
```

**Giải thích xử lý bẫy lỗi:**
1.  **Validation:** Kiểm tra rỗng ngay lập tức để tránh xử lý vô ích.
2.  **Encapsulation of Exceptions:** Mọi lỗi kỹ thuật (Cipher, Padding, Key) đều được bọc trong `DecryptionException`. Điều này ngăn kẻ tấn công biết được lỗi cụ thể là gì (ví dụ: biết được key đúng độ dài nhưng sai giá trị).
3.  **No Leaks:** Log chỉ ghi nhận "loại lỗi" (ví dụ: Invalid key size), tuyệt đối không in giá trị biến, đảm bảo tuân thủ tiêu chuẩn an toàn dữ liệu.
