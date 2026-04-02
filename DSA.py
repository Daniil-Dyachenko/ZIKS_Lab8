import time
import rsa
from Crypto.PublicKey import DSA
from Crypto.Signature import DSS
from Crypto.Hash import SHA256


def measure_time(func):
    def wrapper(*args, **kwargs):
        start = time.perf_counter()
        result = func(*args, **kwargs)
        end = time.perf_counter()
        return result, end - start

    return wrapper


class MessengerUser:
    def __init__(self, name, rsa_key_size=4096, dsa_key_size=1024):
        self.name = name
        print(f"[{self.name}] Генерація ключів RSA ({rsa_key_size} біт) та DSA ({dsa_key_size} біт)...")

        (self.rsa_pub, self.rsa_priv) = rsa.newkeys(rsa_key_size)

        self.dsa_key = DSA.generate(dsa_key_size)
        self.dsa_pub = self.dsa_key.publickey()

    @measure_time
    def encrypt_and_sign(self, message: bytes, receiver_rsa_pub):
        crypto_text = rsa.encrypt(message, receiver_rsa_pub)

        hash_obj = SHA256.new(crypto_text)
        signer = DSS.new(self.dsa_key, 'fips-186-3')
        signature = signer.sign(hash_obj)

        return crypto_text, signature

    @measure_time
    def verify_and_decrypt(self, crypto_text: bytes, signature, sender_dsa_pub):
        hash_obj = SHA256.new(crypto_text)
        verifier = DSS.new(sender_dsa_pub, 'fips-186-3')
        try:
            verifier.verify(hash_obj, signature)
            is_authentic = True
        except ValueError:
            return False, b""

        try:
            decrypted_message = rsa.decrypt(crypto_text, self.rsa_priv)
        except rsa.pkcs1.DecryptionError:
            return False, b""

        return is_authentic, decrypted_message


if __name__ == "__main__":
    user9 = MessengerUser("Абонент 9", rsa_key_size=2048, dsa_key_size=1024)
    user10 = MessengerUser("Абонент 10", rsa_key_size=2048, dsa_key_size=1024)

    print("\n" + "-" * 60)
    print("Абонент 9 -> Абонент 10")

    # 50 байтів
    #msg_to_10 = "Секретний текст для лаби. 123".encode('utf-8')
    # 100 байтів
    #msg_to_10 = "Це стобайтове повідомлення спеціально згенероване Ла.".encode('utf-8')
    # 200 байтів
    #msg_to_10 = "Це довге двохсотбайтове повідомлення призначене для ретельного тестування швидкості роботи криптографічн .".encode('utf-8')

    msg_to_10 = "Сьогодні ввечері відбудеться закрита онлайн-зустріч для обговорення питань безпеки і її покращення. Ти будешь брати участь в ній? .".encode('utf-8')

    print(f"Розмір повідомлення: {len(msg_to_10)} байтів")

    (ciphertext_9, signature_9), sign_time_9 = user9.encrypt_and_sign(msg_to_10, user10.rsa_pub)
    print(f"Шифротекст від абоненту 9: {ciphertext_9.hex()[:40]}...")
    print(f"Час шифрування та підпису: {sign_time_9:.6f} сек")

    with open("intercepted_message.bin", "wb") as f:
        f.write(ciphertext_9)

    with open("dsa_pub_key.pem", "wb") as f:
        f.write(user9.dsa_pub.export_key())

    print("Збережено файли 'intercepted_message.bin' та 'dsa_pub_key.pem' для криптоаналізу.")

    (is_valid_10, decrypted_msg_10), verify_time_10 = user10.verify_and_decrypt(
        ciphertext_9, signature_9, user9.dsa_pub
    )
    print(f"\nАбонент 10 верифікував підпис: {is_valid_10}")
    print(f"Абонент 10 розшифрував текст: '{decrypted_msg_10.decode('utf-8')}'")
    print(f"Час верифікації та дешифрування: {verify_time_10:.6f} сек")

    print("\n" + "-" * 60)
    print("Абонент 10 -> Абонент 9")

    msg_to_9 = "Привіт, 9! Я успішно отримав твоє повідомлення. Так буду приймати в ньому участь, не забудь про пароль 43542124 і логін agf2123.".encode('utf-8')

    (ciphertext_10, signature_10), sign_time_10 = user10.encrypt_and_sign(msg_to_9, user9.rsa_pub)
    print(f"Шифротекст від 10 (hex): {ciphertext_10.hex()[:40]}...")

    (is_valid_9, decrypted_msg_9), verify_time_9 = user9.verify_and_decrypt(
        ciphertext_10, signature_10, user10.dsa_pub
    )
    print(f"Абонент 9 верифікував підпис: {is_valid_9}")
    print(f"Абонент 9 розшифрував текст: '{decrypted_msg_9.decode('utf-8')}'")