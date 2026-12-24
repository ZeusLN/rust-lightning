// Official interoperability test vectors from:
// - Roasbeef/pq-bolt-noise (Delving #3921, testdata/vectors.json, ML-KEM-768+P521packed)
// - Roasbeef/pq-sphinx (Delving #3473, testdata/vectors.json, ML-KEM-768 / DHKEM-secp256k1+ML-KEM-768 / DHKEM-P521+ML-KEM-768)

use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::Hash;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

use crate::ln::pq_onion::{
	construct_pq_onion_packet_for_suite, peel_pq_onion_hop_with_size, PqOnionHopSpec,
	PqOnionKeypair, PqOnionPacket, PqOnionSuite, PqPeeledHop,
};
use crate::ln::pq_transport::{
	encapsulate_hybrid_transport, transport_id_from_pubkey, PqPeerChannelEncryptor,
	PqTransportKeypair, HYBRID_TRANSPORT_ENCAPS_SEED_LEN, HYBRID_TRANSPORT_KEY_SEED_LEN,
};

fn from_hex(s: &str) -> Vec<u8> {
	assert_eq!(s.len() % 2, 0);
	(0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn sha256_of(b: &[u8]) -> [u8; 32] {
	Sha256::hash(b).to_byte_array()
}

#[test]
fn roasbeef_3921_bolt8_mlkem768_p521packed_official_vector() {
	let init_key_seed: [u8; HYBRID_TRANSPORT_KEY_SEED_LEN] = from_hex("754fd82b483d7054d3da6f385cec2223bd7b8f54df7975244a3ba8406cefc08f50628eb6cee0e715adcffc05252328c36f3687769307d55fe05d15009fe7aade92cd6bcfe065701960337e312a9a6cd3a5d93acb4928aa3fcacb5ae61aa12e405780557522c47af77520664181513846809b6dc8421a9c17f0805cf16a0b1311af97").try_into().unwrap();
	let resp_key_seed: [u8; HYBRID_TRANSPORT_KEY_SEED_LEN] = from_hex("1d0eba7299d83576861f35f6b88e8ef511f7df42d41ccc4c74768d701d99194c858385a0af62c9d8ce9ace4032ab975adce6aadec8f74938cf49495cb205f2c6be50ed5852afbc87af3422f2bf782f9d5a508582edde38bb430dc3f9edc0c733ecf89547146b9d58ab8f434df72dbf21d6fac6dc66c18c95a9bfb46f943c038d49ec").try_into().unwrap();
	let init_kp = PqTransportKeypair::from_key_seed(&init_key_seed).unwrap();
	let resp_kp = PqTransportKeypair::from_key_seed(&resp_key_seed).unwrap();
	assert_eq!(sha256_of(&init_kp.public_key_bytes()), from_hex("031658d7e207094637fa757c01320121d2e975367b3192139cf2811e6a0bd87c").as_slice());
	assert_eq!(sha256_of(&resp_kp.public_key_bytes()), from_hex("04dd33fea29ac2bb281d4c40dc9618e2e01192bc38e2ad992947aeaf34c4431f").as_slice());
	assert_eq!(resp_kp.transport_id().as_slice(), from_hex("3930600946eeca23b286fe4d0260750e5c8bc2a6efdb3d232d9cb383ba060838").as_slice());
	assert_eq!(transport_id_from_pubkey(&resp_kp.public_key_bytes()).as_slice(), from_hex("3930600946eeca23b286fe4d0260750e5c8bc2a6efdb3d232d9cb383ba060838").as_slice());

	let mut initiator = PqPeerChannelEncryptor::new_outbound(init_kp, resp_kp.transport_id()).unwrap();
	let mut responder = PqPeerChannelEncryptor::new_inbound(resp_kp).unwrap();
	let (init_ck, init_h) = initiator.handshake_ck_and_h().unwrap();
	assert_eq!(init_ck.as_slice(), from_hex("b2dc783e7a9fb7f1b6fe746e4211eaf29c97f977a4f31380a6b915f1b26281e9").as_slice());
	assert_eq!(init_h.as_slice(), from_hex("c89eca94605186009441900e18fb62935fa487f0f51a0c445ea6db463ecbdc67").as_slice());

	let nonce_r: [u8; 16] = from_hex("c6da2659e300cb1465a515d5df8553f6").try_into().unwrap();
	let eph_seed: [u8; HYBRID_TRANSPORT_KEY_SEED_LEN] = from_hex("2e94a1d2c617c20f654d9ab15bf970d52ea5664cb28c3b4b20ce140fa8ce28e29518c322f529d9963b68c463d88fc58ab4bd46949056ef4de24489b0c781c9bf9ef7624ee1a6333a13089e33f2cb12ac56f51afc27809bab4756d1df3dd03a3dac978f547b34275a28d697d243e9c8d1bf54d57408bd5c3f7ca28d82ef34caaf9e01").try_into().unwrap();
	let act1 = initiator.get_act_one(nonce_r, &eph_seed).unwrap();
	assert_eq!(act1.len(), 1283);
	assert_eq!(sha256_of(&act1), from_hex("fd77e01bf5a6fd1116a0b3711abe3da7f3401bf237b1e37d4184910ac289b6d6").as_slice());
	let (ck1, h1) = initiator.handshake_ck_and_h().unwrap();
	assert_eq!(ck1.as_slice(), from_hex("8a9a6d9ea4feaf85a3ee869033530095aad4ddf0bb901bb97163a7c17d097413").as_slice());
	assert_eq!(h1.as_slice(), from_hex("70e11de397f45978f206b67085e2f41af06d460313eac293e70afda73598529e").as_slice());

	let enc_seed_0: [u8; HYBRID_TRANSPORT_ENCAPS_SEED_LEN] = from_hex("3bfeccd39bf6a473c5c9882b757d40f3ffe3b46057ae0382b11073f0af6ad77d19f3be787d06130aa2f4f85bb6a69d36bda478cb74868a3ab2b26264a094ce1253a3bfd60e26b04c0eae3d624b02493405422f40b67e2fcf82e93c4c8949b57c30ac").try_into().unwrap();
	let (ss_0, ct_0) = encapsulate_hybrid_transport(&from_hex("88870fe6da7b9a957b07522966a3278de3a9fd9c1ccf909cebe942a0542dd800799e417fc668b3e9498411c5ca9b74c20b82835c198421e312cc68bb1fbc72c7b57241377ebc4c79a7133afe18b133097a5477398e186f19320cd3260d46ab1e442b45c1ab757e649ef1c44fd976bbb1f303c33018a281202b916f53f60bd31588063874a08b092f1749eccb0a3a1375482c32bd29ad246cc967839363208308b2ca3f91af0dcb7d0c834a2c20a0a8601e01ebc3d649252510261b43229fec180127761d858104996a1c4c2a9fd28cf1309bf4f2512957bb46e9418fba6820fbafc58a0d0932a2181c87c2ac3384d2cf4a673e6fe618fef718ccfa3d0ba629962bb4ed5744068a3486f9a37c8621198843e909729a399babd89bc7a274f93587ea3185de99a017c39da4c9523eb11cf370132cc284dfe96de083a99b1aaec1909311b675a8b28923f34d3d00358ffc7014899e505ba3ae6922b759c05a745653070d69586a6dca4b96707ab4175dfb2887a2f9c1bf18b44cb807c99244d39a724d3238e96257653c763906c77ff91a86b4b47d6a19dee844f1849d0a4a4364ec97558b8f537b392614745f13cfdb070efd47c144221d6849460860989dc941afa97c84257b2103c54892a6c5c403fdbbac1d6c0ad981618760c07cf33220f6702353b2b895176192c2d9c2b34eb35efe5ac0394091855c6ea3a82816194e509106844622d16497e19469c2062df094245ca52065bcae85844e62d66c1dd6c0b6a4c3098a76e2770904e09226652fc44cb070889b6e537e7354cbe7863a7aa23f2b943e17c5779da99110274093c6867d9635e5f6a349e80e9287c4897741e05c0cb0587337d42442075f33b912eb425c39aa81990a3532552eb4665699a434d0f04345d2861853b726aacdb7084abfcb9d51ab4fd2040689eb78deb9588a299736f9b1b4c885b1965ccfcb2eae20095b3701ca8b148285a40d859327c8c31c25b12af1272421c09d1a50901887ed5278bee8cb563250f78b45d54ba474009d12137587234b971180c372407f050363871adfe21882d7254277a0048676ae80c1083480028302149603038147a9fb343df522085568fec5062c007eb442b76baa02d1a5a6f0127cacf1ccb7852cb5053132796294a48bc2a4742d5a181810421bf09f45f9196781b7818164c1d06cd1f6a91b9c909b636faa26094ea8308609c43bd1ce7d2b337fe7920898b47d82c54a8cab65cb3fab24942b8145f7ca7542e200d3a64e99e0cd3d271d8267b922b60e2cf61aa124aba9d97019e74c77100d108892505bbb8f84607f811f9db12299e39483d02df5601d3ca68babe3ab89156ef1e17d4a4768a5f6762752c4ea218b5b9a5291f42d6dd80acc8999e6f1cdd80712cfe49cefa85be17b68f88342605c5c06c5b6e39a9dda6b26b90b786dd96a71684367b31990178f7465a6acd0032468c5752b8cccd5cacfaa4b0d9b2493a1c73e2571239c202fe06fad578a39f5206b673dbf925c04e788900c059db90064e32c4a68b1bc7a99ede367cbd262addc9fc1264877179a52544f548bbc05786cd680c49ca83bf545c06225abd73a192b778195674839d1c92b7166b2a02fc6dc2c35b0295339d6c6411d32739cb7fd6bf8eea0088f0904e9d024eceae6944e144c8097a72e2836bbb4d1a606172e61baf6cefae745755095a68b98fbcbd9a6397c0565ed10642dd0abfa35e39998ea2cb367b1cde7f4cdee862863998ba36803f45543").try_into().unwrap(), &enc_seed_0).unwrap();
	assert_eq!(ss_0.as_slice(), from_hex("f285774e3527e25eccd8cc2451b60441d910aaea5aaf6cd6f8276274d7229909005e2f8aa5a60a6c844e569ee652bc3ab47a5c2f7cca3f3fed52f306ea6597b64d66a78840119368eba27975de32c8d52234883e00492436b90232e51a917458a8b5").as_slice());
	assert_eq!(sha256_of(&ct_0), from_hex("5bbcd3df933074542c1937794b4dd9a92ac98ef5ecde98016ce45b6ab97ac6ff").as_slice());
	let enc_seed_1: [u8; HYBRID_TRANSPORT_ENCAPS_SEED_LEN] = from_hex("7d29f36261aa9046e2f55c8a3336e678cbf33773be8af25aa6df07c3d37a188b1f0c9832b22f2351807042f4c403b38e802db865ce79728fd2e97c1a6ee1a32009c101c4bab4cacb8eda38120b54b2b7a9b0d7534e357e9f9b61cd2e04acf4ede735").try_into().unwrap();
	let (ss_1, ct_1) = encapsulate_hybrid_transport(&from_hex("db2c8f6ceca11edaa4924071a7403d98c06f4328531b56189c905d1461c693d29dee6babdcb9ab983964b68b51b0160c36b778d3743ffbdcc15f671394fb31f2b8707e7c2870695dc86b137487a8f44c2c94851ff7701d61203e39d051dd1c48726a6b5292a5b540387b83395f602f1ddcb2d80532db607c64dc0f53ca340f45b29d45c35ae9861b77073b225b2714632c31a922d77eed802b5db0719a5b396da6be045a6ad4a499530324b42222cfd16efe24bdedc23c0470c74e6a4b88d834e8e74621b137747a03158b83a5f601493b37b9bb35178864a46704f3437c3039af18e46eb3307fadc26d9deb7f838aadae3947754402baa37f9c991cfc861300357f88f725864491589054bca25e75bc5b7634bf0fe252459584ca49c58e02b847f6795ac0ad55e96e30c60e5d113855fa32b556a8fb4c05d0d2a2810aa8e1f276167b21c83b0d03975fbe8116d78c26868348185135dc8c4214fb432447188f42c8ea03195f356979931dfce0aa63f7aebc04b4ab14cc00394fdc18c21f00838b08b615376871c71145f39589788d8e836056279c0222722fa238eab452e5b99e275aa0968075242c0acb4923a9f666fb67cecbbc5ab4641dbbebac91f666c109afba9488d937aadcf3c8189a7f4b8a642f7033316363eb8759898aa9be3426b8fc6d54e33ee7e86bcf5c6cb648261d4b1902646385a18cec78c262079894eac973e9c067b9b3447c9283fb895cb9a7f486b73745b6b2e9566035c841fc886620689274bc44c9810534c9a560440edc8427f41a37b9bd6921c08c655a4b9a98bb4242ba75c0d30b39c9f4554a73cd8af342599536bab60cdb42ab2d8738bea2bb15733b98d3bdbab86243ab51df886329a62c1f1366a839cd41b9a1251525164207346c1818103588f08f95b0cda6d51def326e159bc745277572048ba26297df6890033136d87515dad12aca03560a6b84b298575f976caaab8006d2c3503c94e6fcc1defc55605aaab7cb82d3436b93aa17df5c0ef917c90f89be790273ec87aaf1512f9037c04489432e5ccbaf4393e5024c6f2c5c9bd7a3503593842789f3067d5fcc6e7697623e23b08d374afa3ca6e9b289535ba6ede6cd1cd66a3b41699d8180fb618086db025d9b80a80ac930993420e0a936db17197054e71ac0e3eac68c50b8187b2dc7ebc30388abafc066e2dcb1e436c3cf25061c9a2cf59c881dd1ced56b2cf347082e52cef416b55b93809b2ab583fb866eb6bd2ac083d43821323acf66286b557835ba35306329c74bf2728a830a4eb8c3fad01f1d4490e8733f11bbb2906a8635d52e9a6a62a5863c93e953e909c522bc87dc6a1209c526286ba79e32700c503022d70017ba489ed5b31bba208b0ac7c0310a47e901c6f15c0bbc2a64201100b005f747647e759a6a8c19d52c6b586c5d7187a7981b981e0a53edac781bd6bd8022a920b4139fd094b2e56bc6018006046106526ddc14bea0d99ee36072117492e1558ed8259173f8689f55a0d548b38fe595de582f2d086f2f659ad3316080b590d981955c706d6254664b2914119c99d0b01d1486b5bac6667cb25eca74cb2b46632fbb3bc40c16317694b445567d6042a60001e4eba35c315f0a11ae391d41d8e03ebfcd6e11c52a70fd314e1da585d7054cfc534f89018048f9a1fa3252074457c6401aa20b1b0f1defd741f846086ceb9e7558565fa8e7b20c6be7dc7fe08b8291b1b5b453560350eaa4fb7b829963481c433b336a3b6b").try_into().unwrap(), &enc_seed_1).unwrap();
	assert_eq!(ss_1.as_slice(), from_hex("4b56b7c37498878df0ac3cadda17754484bdcb9eabc92aec79afac97f0bebb7c014652e2c4d484761a7cc4a0a2d2f7136a8acb311f41471e20dfc9abaf7003d02affa3ab56fd943417af43875a5fa5b766704374a716cd3bfb1948a44c0fc52a89f5").as_slice());
	assert_eq!(sha256_of(&ct_1), from_hex("c67d01ab4a47a4958c47e8379d34c7ba4dda732fa207d855183e55c0bbcc5d0e").as_slice());
	let enc_seed_2: [u8; HYBRID_TRANSPORT_ENCAPS_SEED_LEN] = from_hex("9a09926fcbd0618e15d3b31be1458fa81d38987b9b869bd1f17664b271023bbf045592df7a7fec74bfee6405db5fa047452bd53dffb13e4a7f1f8d2872aafd0cac4888c5ed944344f6359ff548852a76670ac41d183c8b678a76e65ff3f8604172e6").try_into().unwrap();
	let (ss_2, ct_2) = encapsulate_hybrid_transport(&from_hex("5671344359b48fe7342c47041a3184fea97a7d5882b6b893bad2085aac5580b05a08f81c96ec031104c0d027bdc0219f12099a9b092cd649079ce0685855970616221cb8a8ef137b6d9578a275680578809f571a381cb9b909b2233206c1026c4a095f7179674f991185d886c6f04e7becaf705aba05fb16170c88c85823e7f1aafac51744db76ed09a71a92114a758f932744f7b7430836131bc81e13c112bc79af98956cc2ab2344dc82559166e9820357136fb8211e24141914b4b8889972aa4b6bb7cb78d8a961dad4b5dccb2d55648abc473035014b85825e058519388909f7d630386262bba46975875d11a28e1f4b2da3e75c2aa9345c69a442ca3d0fc0a348993be0478fad85223665101f3015a3d4b4c0d6535d113c269b57f6457e121045f2894532f6b341cb52a6dcbe356125b9186c6d526e6386babcec77e89b09388891793ab6c2707fa5067e48a81dc950249f86cf4261bbf4dbadcb320a4e42c489ba3f63626f14859f55a67a39eccf715c89dc1bbbbb6a2337aa8d3a425ac642b8d766b14115af9f6bba1133650d814bce5b1daba07a6bf723f1e77720883d320a0035058aeea73718c2a7db869327a0587d639f20d018348b4895aac49859bd0c9b53ee927badd5945f9641fe6111b981663d98b7bebcae37925348b7776d7c81052b8c1c899b93ab97a92663d3822cc9750feaabccaad73af6b51c5d570d82181cdfd6316a7487ed1a7e9a77155e64b85cb972da0230a0796d9d45413eca1665b43725ec2bad629b22d089f774023cf9a134a0792a75c63ae43318c67d2688766dbc3250f0233ec9a3fde6c0eac24bf9405ec3aa53a9b48b6644c72b3349a4b47dfe8156186919ac80c0f6161983655803673d4809bc2c15081efca16d430bfdf4b29adc5751a7c8159bbea0502bc3c2b928ba39a2d16000c098f57b4a6103662550140cfa49aa9950160bc8f16639b610c04e9aa1377494c58a921998b7bf25ae41a9af0ab67fe243a642cb092b0741d9dc8cebf4cd5bb802638c6c74b260c8a1463ab9bca256aba909a7d5675fa618248bcc05e6361992d2b02ea1c07d5c1305cc00754530756a98a8b40edf09a18da9c6943aa330ac07c289592ea4aabdc7b645659833468f1eaa2baaa4b5b03a8d7a4ac698e129ae0093660bb6e7b39aca124766414b35180feef19b128664d3b44f94b214562299aca94f95a29ccf1c30fb2152ef2564afc498744544eeb379625c0b7148a3492243004c68ff33588eb5244f0b34d7a945d4063b720c18603105abeb3bf1e962add53ab99464ed4703efc04902e11d3b983829416f55d7ced8bc8132e66b4ad6ccc047af2352432c5724d1e3bdd5d207b88802c9b3cbc08b9dd2b87c986ca47033b6a2c98d907920056ac6cf6b65ced70464f75089c4a64ae7a41481aeee282510b37351619d1ebb94f61b27de656730b4c5fcb41404122837293fe8588aa493a6e308b295aa3d76152c3da27ffb53a5ba07581bc57480f64bc592a5a5321b06da8f5caac054b914f3809f4832977c893eadc950021158b118b2633447f7880c8f7281ea1594d13b4c4f9423be543f8c371d1366c49145466f969d2e985198ccb8eeab219eebc5008213a5cd4c21998a45dce6d9d05c1506fd064c5fa8ecaa3664af6de1fe54a301d1ac0599b65373c26d8aca35cb291b303461173b45e8894f177dd60bbd87765da053b33f581a96c223861253dbda03740b04ef81ed575dfb1457b06c72b1df3371").try_into().unwrap(), &enc_seed_2).unwrap();
	assert_eq!(ss_2.as_slice(), from_hex("74e1136985f82aaa76cbe79b8f73c0dc9e683ac8d94a1dd70918f50d7f83d370017dec4a70baa98712250a13c6de388abdbcf1608998b64aa0af11f757584f3b50453ff7a28325abbf92316e8a54e010f9be9d9ec4984794d63370998017cd17b889").as_slice());
	assert_eq!(sha256_of(&ct_2), from_hex("6dc41e52e0e13a4e944662dbc51ac4d7473ac2dc7d1d9e7d3da5a2b1898cf054").as_slice());

	let act2 = responder.process_act_one_and_get_act_two(&act1, &enc_seed_0).unwrap();
	assert_eq!(sha256_of(&act2), from_hex("3fc31378e99e08a9ff1905c7316555a3cf71b0ddc6119393290d86fd46a1f1f3").as_slice());
	let (ck2, h2) = responder.handshake_ck_and_h().unwrap();
	assert_eq!(ck2.as_slice(), from_hex("a100bbb8800397ecfe6ca614eef83997a42f2a16bca338381f3a0c3dfe26d1d8").as_slice());
	assert_eq!(h2.as_slice(), from_hex("17b91ed28000eb26566994e1f4c08bc7ac451fe7c4d2d8f16f3903788f08bf07").as_slice());

	let act3 = initiator.process_act_two_and_get_act_three(&act2, &enc_seed_1).unwrap();
	assert_eq!(sha256_of(&act3), from_hex("00cfe6fecaf8d0836bdbb9ad7957fdbb6fe06019cc639ce4867e342d04a2365c").as_slice());
	let (ck3, h3) = initiator.handshake_ck_and_h().unwrap();
	assert_eq!(ck3.as_slice(), from_hex("43fd51f1ef6c8c1027cc28fbf9af5a5b3b3e509e51d3a8c607948c0aa7648c37").as_slice());
	assert_eq!(h3.as_slice(), from_hex("3dd3bae5d449a2f1729a9e1bb27f8d26795ebd8fd3293351a70f6ae74e30fbed").as_slice());

	let (act4, _) = responder.process_act_three_and_get_act_four(&act3, &enc_seed_2).unwrap();
	assert_eq!(sha256_of(&act4), from_hex("c46daf7a3164ceb8b52c0df60e6706d659b3654a9c207f6004f228593827b706").as_slice());
	initiator.process_act_four(&act4).unwrap();
	let (init_sk, init_rk, _) = initiator.finished_transport_keys().unwrap();
	assert_eq!(init_sk.as_slice(), from_hex("338ec84993fd9e993c7a1fb0d07476a94e7d4f0d89d2e9b173be7a559056b9a7").as_slice());
	assert_eq!(init_rk.as_slice(), from_hex("c371b9698086a06421ba6d96e303c3cec57e8626def49c979fa8d89327a2d7bd").as_slice());

	let r0 = responder.encrypt_message(&from_hex("726573706f6e64657220737065616b73206669727374")).unwrap();
	assert_eq!(r0, from_hex("82710ed2e5d0b512968931ac10a9b542ee5b54ecc91895347f8dcb6ad37260848b06a8a8c09e805f5746d6a725044dbefcede934b8cc2b58"));
	assert_eq!(initiator.decrypt_message(&r0).unwrap(), from_hex("726573706f6e64657220737065616b73206669727374"));

	let checkpoints: &[(usize, &str)] = &[
		(0, "20155f3de52d36e95d3639194b2ac17fed177016028f295b9deb5db4e2f5275ebc217c05b39944"),
		(1, "35fb31a71c1fa19574d0cd98e927d468dfbe7071aaf8bb1dc79ea5a4c745c7a9f9cad1f6f88f3e"),
		(500, "b25f8514542d12f38667a613f9b9cf18feeeab9fe155a9c6013caedd63d489fa0452523b717d48"),
		(501, "c1b4d52972958a092140ff46f649bfca1cef8700aeb66b8b65d33871d025154bf4b02209851031"),
		(1000, "9d9992faca8001a0a9e4e153bb2804dcb8eeb4075eca004147527aeabe6d32200b336e5a1af07e"),
		(1001, "4cad138a0b1af7285abfa09490b182809918d54d3a6b1690a2ce992f06ea23d96502acdabc02eb"),
	];
	for i in 0..=1001usize {
		let ct = initiator.encrypt_message(b"hello").unwrap();
		let pt = responder.decrypt_message(&ct).unwrap();
		assert_eq!(pt, b"hello");
		if let Some((_, expected_hex)) = checkpoints.iter().find(|(idx, _)| *idx == i) {
			assert_eq!(ct, from_hex(expected_hex), "mismatch at message index {}", i);
		}
	}
	assert!(responder.is_peer_authenticated());
}

#[test]
fn roasbeef_3473_pq_sphinx_official_vectors() {
	{
		let suite = PqOnionSuite::MlKem768;
		let max_hops: usize = 4;
		let r: usize = 3792;
		assert_eq!(suite.routing_info_size(max_hops), r);
		let ad = from_hex("6173736f6369617465642064617461204d4c2d4b454d2d3736382c207468726565206f6620666f757220686f7073");
		let mut xof = Shake256::default();
		xof.update(b"pq-sphinx test vector ML-KEM-768, three of four hops");
		let mut reader = xof.finalize_xof();
		let num_hops: usize = 3;
		let mut kps = Vec::with_capacity(num_hops);
		for _ in 0..num_hops {
			let mut ks = vec![0u8; suite.key_seed_len()];
			reader.read(&mut ks);
			kps.push(PqOnionKeypair::from_key_seed(suite, &ks).unwrap());
		}
		let mut enc_seeds = Vec::with_capacity(num_hops);
		for _ in 0..num_hops {
			let mut es = vec![0u8; suite.encaps_seed_len()];
			reader.read(&mut es);
			enc_seeds.push(es);
		}
		let mut init_pad = vec![0u8; r];
		reader.read(&mut init_pad);

		let expected_hops: &[(&str, &str, &str, &str, &str)] = &[
			("9c53499b3a5e0336bd3c82902066af3d059cbbae8bf9e7711ad057299e7a07f1", "666972737420686f70", "b300a916667d1f4c77565e167e08238796a8fa8fcf8a12decae8ee5e7a0e1ced", "9ef79829156ddcfc720bd2f9024a8f820954391e991ecc2f8160779d4c658165", "2547cc705bc381fcc6040d070646ae3e88d61c139e0e691e36d2957d38f1149b"),
			("e7e0f8ceb5a108731737287accd6ce0bd0d28c1d7c269b160cdb77a0e6ef97ed", "", "f1d15cb23fac70eb318d083bf0e8a51cb01796e2a947f91ca28addf2c02b46cc", "b267489f7e90913b00c3c1ec2d4dc6e08ed87b7ec1eeb65cfba77e7b3d75c25b", "263391d53b72ca5e2ee0912626fbbdc382969dcfbdb41aa075ad81fb5db3ebbc"),
			("ef363c1e072cad62ceeb8e2cb7e8791ef556140b3bd6f1b201698b05a480d3a8", "66696e616c20686f70207061796c6f6164", "7886258bc1907fa41a49d00662da1e10e4031f69d1ea2e6f77d56a92e4abddbb", "4cf94b9876faaff14c8e17c2417ab627bd7c1fd3b10b1ca880c83fb019665a2a", "f6ff2910744d37907f6715f98dc73f3a1ee39c239f1d417e74f50669d5b4e0b9"),
		];
		let mut specs = Vec::with_capacity(num_hops);
		for i in 0..num_hops {
			assert_eq!(sha256_of(&kps[i].public_key_bytes()), from_hex(expected_hops[i].0).as_slice());
			specs.push(PqOnionHopSpec {
				kem_pk: kps[i].public_key_bytes(),
				payload: from_hex(expected_hops[i].1),
				encaps_seed: enc_seeds[i].clone(),
			});
		}
		let (pkt0, secrets) = construct_pq_onion_packet_for_suite(suite, max_hops, &specs, &init_pad, &ad).unwrap();
		let mut cur = PqOnionPacket::from_bytes_for_suite(suite, max_hops, &pkt0.to_bytes()).unwrap();
		for i in 0..num_hops {
			assert_eq!(secrets[i].as_slice(), from_hex(expected_hops[i].2).as_slice());
			assert_eq!(sha256_of(&cur.to_bytes()), from_hex(expected_hops[i].4).as_slice());
			let peeled = peel_pq_onion_hop_with_size(&cur, &kps[i], r, &ad).unwrap();
			match peeled {
				PqPeeledHop::Forward { payload, next_packet, shared_secret, replay_tag } => {
					assert!(i + 1 < num_hops);
					assert_eq!(payload, from_hex(expected_hops[i].1));
					assert_eq!(shared_secret.as_slice(), from_hex(expected_hops[i].2).as_slice());
					assert_eq!(replay_tag.as_slice(), from_hex(expected_hops[i].3).as_slice());
					cur = next_packet;
				},
				PqPeeledHop::Final { payload, shared_secret, replay_tag } => {
					assert_eq!(i + 1, num_hops);
					assert_eq!(payload, from_hex(expected_hops[i].1));
					assert_eq!(shared_secret.as_slice(), from_hex(expected_hops[i].2).as_slice());
					assert_eq!(replay_tag.as_slice(), from_hex(expected_hops[i].3).as_slice());
				},
			}
		}
	}
	{
		let suite = PqOnionSuite::DhkemSecp256k1MlKem768;
		let max_hops: usize = 2;
		let r: usize = 1385;
		assert_eq!(suite.routing_info_size(max_hops), r);
		let ad = from_hex("6173736f636961746564206461746120736563703235366b31206879627269642c2066756c6c20726f757465");
		let mut xof = Shake256::default();
		xof.update(b"pq-sphinx test vector secp256k1 hybrid, full route");
		let mut reader = xof.finalize_xof();
		let num_hops: usize = 2;
		let mut kps = Vec::with_capacity(num_hops);
		for _ in 0..num_hops {
			let mut ks = vec![0u8; suite.key_seed_len()];
			reader.read(&mut ks);
			kps.push(PqOnionKeypair::from_key_seed(suite, &ks).unwrap());
		}
		let mut enc_seeds = Vec::with_capacity(num_hops);
		for _ in 0..num_hops {
			let mut es = vec![0u8; suite.encaps_seed_len()];
			reader.read(&mut es);
			enc_seeds.push(es);
		}
		let mut init_pad = vec![0u8; r];
		reader.read(&mut init_pad);

		let expected_hops: &[(&str, &str, &str, &str, &str)] = &[
			("c0f92e063cfde44e1c36707842b72a442664e8f794757ac9887c98711d908d50", "010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101", "47af3941e0b4efbcfd892b789909152fe191055bfdd3a53fdedceaa91f055bf6", "16b610e53ad43d1bb3cc79219e6015a87b17f8b4ad77cf1a90f3bd64beb57255", "b860c6701c97d9484df64d4aa502c75e839244bf3ca74ea6d85c26aea9a6e26b"),
			("f13036209d7381b1941c7caa21d81887f9c61772a5777d7cf399a76dbaa2adcb", "020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202", "a40cef1515052158ba08497116ef3f7f362c6f1629934283b4707450548e5861", "de6b081f60086722f1fcda82264b141504745c17e861c73032c62ee2246e9b49", "ac59896e2e6fd7cd48cdd09ffaec59a7b22d46be468358d4795f6c1e6e7fd601"),
		];
		let mut specs = Vec::with_capacity(num_hops);
		for i in 0..num_hops {
			assert_eq!(sha256_of(&kps[i].public_key_bytes()), from_hex(expected_hops[i].0).as_slice());
			specs.push(PqOnionHopSpec {
				kem_pk: kps[i].public_key_bytes(),
				payload: from_hex(expected_hops[i].1),
				encaps_seed: enc_seeds[i].clone(),
			});
		}
		let (pkt0, secrets) = construct_pq_onion_packet_for_suite(suite, max_hops, &specs, &init_pad, &ad).unwrap();
		let mut cur = PqOnionPacket::from_bytes_for_suite(suite, max_hops, &pkt0.to_bytes()).unwrap();
		for i in 0..num_hops {
			assert_eq!(secrets[i].as_slice(), from_hex(expected_hops[i].2).as_slice());
			assert_eq!(sha256_of(&cur.to_bytes()), from_hex(expected_hops[i].4).as_slice());
			let peeled = peel_pq_onion_hop_with_size(&cur, &kps[i], r, &ad).unwrap();
			match peeled {
				PqPeeledHop::Forward { payload, next_packet, shared_secret, replay_tag } => {
					assert!(i + 1 < num_hops);
					assert_eq!(payload, from_hex(expected_hops[i].1));
					assert_eq!(shared_secret.as_slice(), from_hex(expected_hops[i].2).as_slice());
					assert_eq!(replay_tag.as_slice(), from_hex(expected_hops[i].3).as_slice());
					cur = next_packet;
				},
				PqPeeledHop::Final { payload, shared_secret, replay_tag } => {
					assert_eq!(i + 1, num_hops);
					assert_eq!(payload, from_hex(expected_hops[i].1));
					assert_eq!(shared_secret.as_slice(), from_hex(expected_hops[i].2).as_slice());
					assert_eq!(replay_tag.as_slice(), from_hex(expected_hops[i].3).as_slice());
				},
			}
		}
	}
	{
		let suite = PqOnionSuite::DhkemP521MlKem768;
		let max_hops: usize = 3;
		let r: usize = 2706;
		assert_eq!(suite.routing_info_size(max_hops), r);
		let ad = from_hex("6173736f636961746564206461746120502d353231206879627269642c2074776f206f6620746872656520686f7073");
		let mut xof = Shake256::default();
		xof.update(b"pq-sphinx test vector P-521 hybrid, two of three hops");
		let mut reader = xof.finalize_xof();
		let num_hops: usize = 2;
		let mut kps = Vec::with_capacity(num_hops);
		for _ in 0..num_hops {
			let mut ks = vec![0u8; suite.key_seed_len()];
			reader.read(&mut ks);
			kps.push(PqOnionKeypair::from_key_seed(suite, &ks).unwrap());
		}
		let mut enc_seeds = Vec::with_capacity(num_hops);
		for _ in 0..num_hops {
			let mut es = vec![0u8; suite.encaps_seed_len()];
			reader.read(&mut es);
			enc_seeds.push(es);
		}
		let mut init_pad = vec![0u8; r];
		reader.read(&mut init_pad);

		let expected_hops: &[(&str, &str, &str, &str, &str)] = &[
			("447530557359c60c1bba2e71003e0017ddbba1f46842ecc7d42b46e84fca2ad2", "666972737420686f70", "6bc25fd13f0355d83de9e1c3645d290c6f1b9b65fae707327b1dfc5863b95236", "5dec939c00d4910fd7920a18a383ff43ce2478ed6201b721162c0083f13a0080", "aa9c63c1f082e81cb41725ec4b53211f34ece53c464dc10f89fcc665e2faf447"),
			("b5e7be828434be3e8569bf71aa3e3b81d3e49ca69ab7bb79ecf4e3b5f8c7db06", "66696e616c20686f70207061796c6f6164", "0217c8b3f382807ec6523935508ee87f0424478657d2b084c63d198d47ad5be6", "dbc631760b557753ffbf397be8c41148a8276df33a8e0cdf01c2b5f4885572c1", "5f69107a3848a5b168e5e7312ab97ce90c0c046f02dd1b4edf86e875a1440cf4"),
		];
		let mut specs = Vec::with_capacity(num_hops);
		for i in 0..num_hops {
			assert_eq!(sha256_of(&kps[i].public_key_bytes()), from_hex(expected_hops[i].0).as_slice());
			specs.push(PqOnionHopSpec {
				kem_pk: kps[i].public_key_bytes(),
				payload: from_hex(expected_hops[i].1),
				encaps_seed: enc_seeds[i].clone(),
			});
		}
		let (pkt0, secrets) = construct_pq_onion_packet_for_suite(suite, max_hops, &specs, &init_pad, &ad).unwrap();
		let mut cur = PqOnionPacket::from_bytes_for_suite(suite, max_hops, &pkt0.to_bytes()).unwrap();
		for i in 0..num_hops {
			assert_eq!(secrets[i].as_slice(), from_hex(expected_hops[i].2).as_slice());
			assert_eq!(sha256_of(&cur.to_bytes()), from_hex(expected_hops[i].4).as_slice());
			let peeled = peel_pq_onion_hop_with_size(&cur, &kps[i], r, &ad).unwrap();
			match peeled {
				PqPeeledHop::Forward { payload, next_packet, shared_secret, replay_tag } => {
					assert!(i + 1 < num_hops);
					assert_eq!(payload, from_hex(expected_hops[i].1));
					assert_eq!(shared_secret.as_slice(), from_hex(expected_hops[i].2).as_slice());
					assert_eq!(replay_tag.as_slice(), from_hex(expected_hops[i].3).as_slice());
					cur = next_packet;
				},
				PqPeeledHop::Final { payload, shared_secret, replay_tag } => {
					assert_eq!(i + 1, num_hops);
					assert_eq!(payload, from_hex(expected_hops[i].1));
					assert_eq!(shared_secret.as_slice(), from_hex(expected_hops[i].2).as_slice());
					assert_eq!(replay_tag.as_slice(), from_hex(expected_hops[i].3).as_slice());
				},
			}
		}
	}
}
