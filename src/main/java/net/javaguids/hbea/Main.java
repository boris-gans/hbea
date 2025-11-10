package net.javaguids.hbea;

import net.javaguids.hbea.cipher.CipherEngine;
import net.javaguids.hbea.cipher.HybridBlockCipher;
import net.javaguids.hbea.io.InputFileHelper;
import net.javaguids.hbea.keys.KeyGenerator;
import net.javaguids.hbea.keys.KeyMaterial;
import net.javaguids.hbea.keys.SHA256KeyGenerator;
import net.javaguids.hbea.message.BasicMessageProcessor;
import net.javaguids.hbea.message.MessageProcessor;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Scanner;

public final class Main {
    /*
     * High-level driver that documents the full lifecycle:
     * 1) list candidate plaintext files,
     * 2) generate deterministic keys from the user seed (email),
     * 3) normalize messages into 32-byte blocks,
     * 4) run DES-style rounds (IP -> expansion -> S-box -> permutation -> FP),
     * 5) decrypt to prove reversibility.
     */
    private static final int BLOCK_SIZE = 32;
    private static final int ROUNDS = 6;

    private Main() {
    }

    public static void main(String[] args) {
        // Step 1: show the user every file inside inputs/ so they always pick an existing payload
        Scanner scanner = new Scanner(System.in);
        InputFileHelper fileHelper = new InputFileHelper(Paths.get("inputs"));
        List<Path> files = fileHelper.listInputFiles();

        if (files.isEmpty()) {
            System.out.println("No input files found in the inputs directory.");
            System.out.println("Add .txt files to inputs/ and run the program again.");
            return;
        }

        // Step 2: let the user decide which plaintext to transform
        System.out.println("Available input files:");
        displayFileOptions(files);
        Path selectedFile = promptForFileSelection(scanner, files);
        System.out.println("Selected input: " + selectedFile.getFileName());

        // Step 3: capture the seed that drives SHA-256 key generation
        System.out.print("Enter a key seed (email or phrase): ");
        String seed = scanner.nextLine();

        // Step 4: wire up each pipeline stage (key gen, message processor, DES-style cipher)
        KeyGenerator keyGenerator = new SHA256KeyGenerator();
        MessageProcessor processor = new BasicMessageProcessor(BLOCK_SIZE);
        CipherEngine cipherEngine = new HybridBlockCipher(BLOCK_SIZE, ROUNDS);

        // Step 5: perform key generation and message processing before rounds start
        KeyMaterial keyMaterial = keyGenerator.generateFromSeed(seed);
        String originalMessage = fileHelper.readFile(selectedFile);
        byte[] preparedMessage = processor.prepareForEncryption(originalMessage);

        System.out.println("\n--- Key Generation ---");
        System.out.println("Master key (hex): " + toHex(keyMaterial.getMasterKey()));

        System.out.println("\n--- Message Processing ---");
        System.out.println("Original message length: " + originalMessage.length() + " chars");
        System.out.println("Prepared blocks: " + preparedMessage.length / processor.blockSize());

        // Step 6: encrypt and call out that each 64-bit segment within the 32-byte block
        //         runs through IP -> Expansion D-box -> S-Boxes -> P-Box -> FP
        System.out.println("\n--- Encryption ---");
        byte[] cipherText = cipherEngine.encrypt(preparedMessage, keyMaterial);
        System.out.println("Ciphertext (hex): " + toHex(cipherText));

        // Step 7: decrypt using the same tables and keys (round order is reversed internally)
        System.out.println("\n--- Decryption ---");
        byte[] decrypted = cipherEngine.decrypt(cipherText, keyMaterial);
        String recovered = processor.recoverPlaintext(decrypted);
        System.out.println("Recovered message:\n" + recovered);
    }

    private static void displayFileOptions(List<Path> files) {
        for (int i = 0; i < files.size(); i++) {
            System.out.printf("%d) %s%n", i + 1, files.get(i).getFileName());
        }
    }

    private static Path promptForFileSelection(Scanner scanner, List<Path> files) {
        while (true) {
            System.out.print("Choose a file number to process: ");
            String input = scanner.nextLine();
            try {
                int index = Integer.parseInt(input);
                if (index >= 1 && index <= files.size()) {
                    return files.get(index - 1);
                }
            } catch (NumberFormatException ignored) {
                System.out.println("Please enter a valid number.");
            }
            System.out.println("Selection out of range, try again.");
        }
    }

    private static String toHex(byte[] data) {
        StringBuilder builder = new StringBuilder(data.length * 2);
        for (byte datum : data) {
            builder.append(String.format("%02X", datum));
        }
        return builder.toString();
    }
}


//IN:
//    File number: 1 (sample-long.txt)
//    Key seed: bgans.ieu2023@student.ie.edu

//OUT:
    //--- Key Generation ---
    //Master key (hex): ADDE073D8AD7286DA07D1DC7C93C5789E268D6676ECD5CC6DB59DB996E71E334

    //--- Message Processing ---
    //Original message length: 1730 chars
    //Prepared blocks: 55

    //--- Encryption ---
    //Ciphertext (hex): 2F3072256C7867FB23856D93FE8D1F04E227E330C01D574D8A7AA72B9285CA834B0BA50DE84009E35F32D53C3F2A2D7B1535F0DFD90CAF9BE2CB44A2C24641D80892DF1AC8B140D16C6138634F4F0BBF1705C19259F6D461BFDF747A139F1870BF486769A463C08B618340D79416E229B68669E8B5A0BD90917CC9B4B48AFB79C2FD6132DF8DAC10AE543A9C76F63C49F9EEB54FBC642F7700D8E87E11D956AC799B95CF88A26115D575D6EE5B6B0E4546199CAA252F76FCD42E18C51141D78692659DEF6EC19CF5A31448E7746FF91A0E6C3532EBBCCB1D7D59D6F3C48FF4AF85CF6CC4597C7EDB74C93DF02D219D7BF3850115BFE1C89E3C9D304CE8950173FB3CD860E26104578C197CEBAC73B6987537D5907C9F684AA6442C8D6704341FDE72D4D6ADBFDB7E632143608DD496F716DB6F94725463DFC05630402C081278E712C7BE921835BDAEE95E5CAE3FD85431C8EF34E6381752DB3D9A6D32CB71447A12C4E9167E212B43834A7FAC45F6A334E03C648C09D006101D2D1FB902181A5A2A784E7FC23FC5EBA3B2FFF533C646C04AC54383EB5C6A8DD9988B9256A791725B96E57F36D7943E5CD7F1B5EABB2C8628283E141F6FF4C6C5904B3D420D1420ADB2EF56309C47AB5D4643EA9217CBFC4321CCD7E9B4629E2F166AB2CF9E2C19F5DB2E84846E56AD1C2C42647DD9C95682B9474F400BA8372DAD9B68946016D6660C134C493CF7BC56842119DEF183553B10919FCF79961E7BA49DDF6168EF85DDCDC30C1F889BE8F615F8F899A84150841B423C6B30AB94EDF51725415565726AD611C08A8E3BA801460AE90B3363F8834A17DB96066A33CE6B6F7433809A9D7E755F11ADC30C15B14AE1A4C09F7A5627DCD405F83351A4EE40206EF0E40CC011207F0A4B911E0B8F47DFC5C4A58F9D3D527BB5F4CB06E6C1239A44EDAB965A788E5310757ECC6D53E425BA91F63A38494BECFEA693E5B2CBAD364697A88E324F84C07BD077F85D714528A4093C493C7783CBFA02C8B9E8FBA4EE635772C508788E55CDBA4636B8CF825D43B95156B19365679CE9BFA6140014CAD10E2F56327BB9C603C755546E604C2ABAFA29813D394FACB95B9B901E34D33F781700345755DD17B64D940477B5240407528F68FB45826DEDE75C8E1C69F4114535AA82A4055B767BC21E70CAD4DB05707254A27DBDCA8700BADA0963C29D947756C6945042FCBE52057BC3E590560EDCD843CA75FFB46D0FF60F06A95933B48DBFE2573B94E8B4CA71F1CE287350B28A2C32CEE2A7BE6E8E82C51CA84432487D82E7D3917EF783B940338185AF9D37AAF51B21979DD246219416E96E989E2723E8BB380E7ECDBD3CF49FA0A71C7BBA01F355AA1F30F2BD8A314D94FA534E8EC87438931AB15DB02E4091EB016DBBAE865E861DF09F02548CBEC779F1E4EBCBDCFA3F23F3B062B9521B11D29B8AC7A731A1BB90C0477FC4EAB462AEDB118D83DB2CFA8EFF75A5AADA935719481DEEB19A321132D9ED1713AE2D4F2BC44FB3CB69309B206AE42D2F1C2A92685627DCD405F83351FECB678875FEF02B086CC5DEAA0384819F452876ACF1777B15F11C8FCCCFD2A8BE783B84310D65A98E58EBA97535C257D520BE18E7520DECF2C5BA2350CB60066639311EE6090A3A1E7C862B9BD8D37C2BDF33A28CC7B7B413CB584D6DDAAEE85F8F8B83CA5A7D376A972235115EBDBA82D2D25082D848CF7B0071E5919BF82AB1748B1D89EED4BBADDFF31328782C9547EB3B754570F98F7510923099CE967BEB9E9DA5AB7E0E6446D0716E7BB838CD10503B0E78F8E7495036748A7A1A208479C0AA1F630FF731DE123CE2B71E7D99D8B1A9CC85E3BBC5412F03BA80CCDD6A7A611E725546D88BF89F052FB9015D11B765E319CC150E425756E46A566D383E85371A1AA25E70853898E40B0D969516B78AAEE843ECFF009225D9DFD3D46DC53A32E90B06A938B01820FBF3C332D7F680DD638FD2124C63D9847A89BFDC7140B69FD6DED2094DF7607D65D44ECBC20B97B81DB0CDAAF5EDE06D5408361EC2566C3BA77CB274645B95D763D8EF73F6D103FC35D8AAB7AD66FD732DC2023741AAF062F93719280773745F539DA41BC51714D97CEF4BDCBCD8A1928726E8DDE21BD31EC647F1B8B1FBCABAB52ED1BBA5C943834A7FAC45F6A3F6DC0F568C8432037CB135AE64BEC71DB17E91F8D02EADA2DE0F04EF55F9AC27B2A697332F761D5AF69267F4CA3677B499E81AABFE1C0B8FC6C1600A4AD5BBFF76ED18A1C32706D8A341405EAF167AC1697648A62E526410534F3CB0C916EF5DD8FC49E3435755D5327BB9C603C755545A182BCD5A49892C4C7FBEF25C0292E45836DDEA04E1381CD3E2FFAE6A3695E6FF2AF097FB1D2A150AA770F1B12DD562D2B0195E802BC2AAD4E46C6963D917A37245BC9DDAB693BF34761A6765F4EE12C2D708DF68967A1445249E215E352032B2DFBFC27FB0CDAD

    //--- Decryption ---
    //Recovered message:
    //The US Senate took the first step to ending the longest shutdown in history on Sunday night, after a group of Democratic lawmakers crossed party lines and endorsed a compromise plan to reopen the government.
    //
    //Eight Democrats voted along with all but one Republican senator to advance a deal, which was negotiated behind closed doors by rank-and-file Democrats, Republican senators and the White House. The final vote was 60-40 in favour of advancing the agreement.
    //
    //A deal would reopen the federal government and keep it funded until the end of January. It would also reverse the lay-offs initiated by the White House during the shutdown and guarantee that furloughed workers receive back pay, while including a concession by Democrats on healthcare tax credits that have been a key sticking point in the funding stand-off.
    //
    //After Sunday’s procedural vote, the deal will now need to be debated and passed by the Senate and signed off by the Republican-controlled House of Representatives before the shutdown can end.
    //
    //US President Donald Trump appeared confident late on Sunday, the 40th day of the shutdown. “It looks like we are getting close to the shutdown ending,” he told reporters. “You’ll know very soon.”
    //
    //The Senate vote was a breakthrough in a shutdown that has dragged on for nearly six weeks, rattling the federal workforce, bringing many public services to a halt and jeopardising welfare benefits for tens of millions of Americans.
    //
    //Tim Kaine, Democratic senator for Virginia and one of the eight to side with Republicans, said a possible deal would “protect federal workers from baseless firings, reinstate those who have been wrongfully terminated during the shutdown and ensure federal workers receive back pay”.
