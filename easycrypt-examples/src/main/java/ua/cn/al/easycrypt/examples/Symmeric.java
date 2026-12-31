/*
 * Copyright (C) 2018-2024 Oleksiy Lukin <alukin@gmail.com> and CONTRIBUTORS
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *         http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ua.cn.al.easycrypt.examples;

import ua.cn.al.easycrypt.CryptoFactory;
import ua.cn.al.easycrypt.CryptoNotValidException;
import ua.cn.al.easycrypt.KeyGenerator;
import ua.cn.al.easycrypt.SymCryptor;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Introduction to EasyCrypt: Simple symmetric encryption with default crypto
 * parameters It should work for all supported cypto systems
 *
 * @author Oleksiy Lukin alukin@gmail.com
 */
public class Symmeric {

    /**
     * @param args the command line arguments
     */
    public static void main(String[] args) {
        //Create factory with default crypto settings
        CryptoFactory factory = CryptoFactory.newInstance();

        System.out.println("Using crypto settings: ");
        System.out.println(factory.getCryptoParams().toString());
        KeyGenerator kg = factory.getKeyGenerator();
        byte[] symKey = kg.generateSymKey();
        try {
//Prepare side A        
            SymCryptor cryptorA = factory.getSymCryptor();
            cryptorA.setKey(symKey);
            // The cryptor generates a fresh IV and includes it in the message.
            String plainA = "Hello, Bob!";
            byte[] msgA = cryptorA.encrypt(plainA.getBytes());
//Prepare side B        
            SymCryptor cryptorB = factory.getSymCryptor();
            cryptorB.setKey(symKey);
            byte[] decr = cryptorB.decrypt(msgA);
            String stringDecr = new String(decr);
            if (plainA.equals(stringDecr)) {
                System.out.println("Bob received message: \n");
                System.out.println(stringDecr);
            } else {
                System.out.println("Bob did not receive message: \n");
            }
        } catch (CryptoNotValidException ex) {
            Logger.getLogger(Symmeric.class.getName()).log(Level.SEVERE, "Something is wron with keys", ex);
        }

    }

}
