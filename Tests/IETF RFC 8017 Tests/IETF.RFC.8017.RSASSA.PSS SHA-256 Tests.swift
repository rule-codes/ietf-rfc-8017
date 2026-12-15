import IETF_RFC_8017
import Testing

extension `IETF.RFC.8017 Tests`.Test.Unit {

    @Test
    func `Wycheproof RSASSA-PSS SHA-256 vectors with a 32-byte salt`() {
        var count = 0
        do {
            let key = IETF.RFC.`8017`.Key(
                modulus: hex(
                    """
                    00a2b451a07d0aa5f96e455671513550514a8a5b462ebef717094fa1fee82224
                    e637f9746d3f7cafd31878d80325b6ef5a1700f65903b469429e89d6eac88450
                    97b5ab393189db92512ed8a7711a1253facd20f79c15e8247f3d3e42e46e48c9
                    8e254a2fe9765313a03eff8f17e1a029397a1fa26a8dce26f490ed81299615d9
                    814c22da610428e09c7d9658594266f5c021d0fceca08d945a12be82de4d1ece
                    6b4c03145b5d3495d4ed5411eb878daf05fd7afc3e09ada0f1126422f590975a
                    1969816f48698bcbba1b4d9cae79d460d8f9f85e7975005d9bc22c4e5ac0f7c1
                    a45d12569a62807d3b9a02e5a530e773066f453d1f5b4c2e9cf7820283f742b9
                    d5
                    """
                ),
                exponent: hex("010001")
            )!
            let scheme = IETF.RFC.`8017`.RSASSA.PSS(.sha256, saltLength: 32)
            let vectors: [Vector] = [
                Vector(
                    1,
                    message: hex(""),
                    signature: hex(
                        """
                        4f01e0c12b08625ecac89a69231906edf826380f37c959a96690d046316d68ff
                        ce9d5c471694fcebfc6b45534864689256e4fc81c78e583f675d0c94b4496474
                        51e81beff01a11a516d5e5ce3f1a910437cb8a3a5096b19fb15f4524a35b23d8
                        9cdba12cf5b71aac1047b28c562df7c5542c34ce23a182cf7e0e231934b17294
                        799d44877a1d68ef1b8f073619b7618e6b7c22db20030d98cf591ffc3d4da5f5
                        8613ecd5ecfc3b40a1d02f40891ca43695cd4c088b05a8054c89c595a47e2748
                        16f35384226f74459ee63e25a1bfc03c360490552ec38343f8ace502f065303b
                        00bc0ec320711b211fde92e57feb9013c3609342495ec0d7cabdec21e54acc38
                        """
                    ),
                    valid: true
                ),
                Vector(
                    2,
                    message: hex("0000000000000000000000000000000000000000"),
                    signature: hex(
                        """
                        0658c68fe0895646056d9bca422a64fe48813b4e14f0c8c4122e56d345b6813d
                        c6286ffde014617e351c7af0a0d2c0f285def79cb734e1e055a25fa6fddc1c07
                        da17b4b235c637413b1849c24311fa72331f4c0458c364a4916de8619b884d7e
                        37288fad12926fc091f4851686a04fd0a504dbce3db370663a6ea6128fea86c2
                        ca94c63e0d34d7f2c845b5d71d9a5e544451f524a451acb85c49bba7864e0a34
                        a48613a819caf3dfd0d510c940f1df21c3373915be1f3509a557fa4d5a4e9f27
                        3e85467961133e2482c0907386454228fb0246638616fc31bbb6fa7c2361b803
                        5994eec69a923f4c0bb0ba8696dfe8b1400c2398d7b343fdf498b1116c8de602
                        """
                    ),
                    valid: true
                ),
                Vector(
                    3,
                    message: hex("54657374"),
                    signature: hex(
                        """
                        401eb03cdb47ca88033e3030f6bdecbac8f5c8fc1dd6a13d23d379ed9a2b3098
                        91d13d74fea9d21d159b9e6d8f37efa2489962e24555f56dd434ff1d31ce4f9f
                        5abd3f22cbea8b691d6a11e44efb83e2bca155e6a164325e0fde2a8865afd5c9
                        f51161a9d615f62af7ec2e31b3e5ab649c164490d31d88cfae35b84aea792569
                        0f929a144b6d2f48e8fb894a52deecd1b9a6496990c4ecf1588699a42cacd10c
                        53af350514e4291ea9a058e77f101e32c1c0cefa61d945f7bc931f8bd19e7ba3
                        169358a60e5a8b0123bc3199b9fdcafe8e519c41ba675491a27b85e44ef2d772
                        77c10fe107293c8290186913bc9a99b640d8da041b64f31eab1d35920985f4a5
                        """
                    ),
                    valid: true
                ),
                Vector(
                    4,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        68caf07e71ee654ffabf07d342fc4059deb4f7e5970746c423b1e8f668d53322
                        75cc35eb61270aebd27855b1e80d59def47fe8882867fd33c2308c91976baa0b
                        1df952caa78db4828ab81e79949bf145cbdfd1c4987ed036f81e8442081016f2
                        0fa4b587574884ca6f6045959ce3501ae7c02b1902ec1d241ef28dee356c0d30
                        d28a950f1fbc683ee7d9aad26b048c13426fe3975d5638afeb5b9c1a99d162d3
                        a5810e8b074d7a2eae2be52b577151f76e1f734b0a956ef4f22be64dc20a81ad
                        1316e4f79dff5fc41fc08a20bc612283a88415d41595bfea66d59de7ac12e230
                        f72244ad9905aef0ead3fa41ed70bf4218863d5f041292f2d14ce0a7271c6d36
                        """
                    ),
                    valid: true
                ),
                Vector(
                    5,
                    message: hex("4d657373616765"),
                    signature: hex(
                        """
                        599724adc1bae31e84eb6e1399cd90cd67f48b432c63719b600402384aaea9b2
                        1ee864cdcf259029180877c847a223912b0647f066a59a65df6c2d3a6675b145
                        0f0b05185cee486bfac56cfded182babcefe60568a6954f026cb2f59002a2f75
                        5e9bce49793f280d89822c9bd3a06a7ad2209c3d6cab7c1f74c8bbf4bf374e7a
                        e8a539fccb83a78cff96a4f538adeba0869659d0e9647d98f96cb55d9cb7e584
                        40c4c9d85b8e9dc602e909e29e45f2b82ded44f40e9ceb1292da20063967e3a1
                        16f4aeb202863cea523f215b8ec7fc4f6a22cd8652ed661e33803f3fa1be966f
                        a8754cc7b0fa894cee0f045efba14c4f4a1d7cb837cea69e30522526b8a5878f
                        """
                    ),
                    valid: true
                ),
                Vector(
                    6,
                    message: hex("61"),
                    signature: hex(
                        """
                        4e68a8375e086990bde05fc4bbde2d368f8d96a5bbcf16d9239fcdd45942d764
                        fc2317d90f4f62ec80059490240be8f32dfc32414a427c7e34be25ed0dcaee69
                        27881e797db97a0341fdde459b9cc915d0a348e15dcbfe1b0780472f52a887fa
                        ffc988a9ceb677e1cf5638e44a9d6f2532417ed0bde5d67f5dc9229ef1f3cfd9
                        cb46c695738fd006cc62d02f5df76996270223060f72505ccfbdf4e88d961e2e
                        7763705480335148ecdd23d1202c26a963860dc769a43e44c72285092ba7f24d
                        81844e612bf03f9c2ddd4e5960622f71672f4e42b8a8f36c6847a05f70400207
                        471c575d6a960fac1de809118efb52903ca37f12d40f6de74decb9a5b8a415d4
                        """
                    ),
                    valid: true
                ),
                Vector(
                    7,
                    message: hex("e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"),
                    signature: hex(
                        """
                        8bdd6db90323f3bf26a36a4ab5b92180c96881bd32b66317c4b48c2ba1421f84
                        34000c06adde4264c6ea2d5346468c6d5e97cb13d3cb932e523ac57b59c814fa
                        0397ca6dcc9bec4be1147d77abcd318a6aba1af46ede2f5640da06511a006fd1
                        bd5fb8e04be22789956adc47bbec7988be477150f9b24a07dff51530e8f0c14c
                        fef7d25ca141f512939987b7eb0825633d41a48742bd7f56d4db9733d92ac0f3
                        6b4041f51332695f551ec91076da2301120c438eb9ec197cbe318d4571b6b790
                        98d17eded0ca47747a143e34f882ad6e3f490f3a710ff7ec1bffce022027165d
                        96281e593180c67f44aeda9ce6605e6b8e5eac1347695dab211a965bb3d3f928
                        """
                    ),
                    valid: true
                ),
                Vector(
                    8,
                    message: hex("343236343739373234"),
                    signature: hex(
                        """
                        3a52bec84b5b41e09358a7fe24bb7ae0cb39364374c911e0d3f011f2c4c79667
                        f43eb700fcb33e44533654b3efdb37e627eaf1352d21a187a70a86b79b2c34ae
                        3eef944e3e61d361c3baa446dd465f2ddc0b2ae7bc8beec1761922fb5d7aa6cc
                        4fab9d1a0835f15cd71ccb3fcb57c578a46a7197dab478b7d1ed7c6235dea3b1
                        17472c334c3a18fb8a574922f511d7ebf030201dd7457a3860a6af6252ddaf90
                        d07d90aca03f7037223400c066db1d7feb91d84815af2430190a2170ac7eeff8
                        98ebd5c4c7e9bed19aa86293aa257a9ad0a5146be80e7ce6081c8906d269d06b
                        f037e34ee18aba113dcfc98eca70abed7249dc9a49f971648e58d7db2282ed6a
                        """
                    ),
                    valid: true
                ),
                Vector(
                    9,
                    message: hex("37313338363834383931"),
                    signature: hex(
                        """
                        0b47d3bfedac89323cef0d273035674b937f4106355c0baabf6664a57b3064a7
                        89592ec5ec4a63997b6f3dd81b0514a78b8824edb2b0ffaf45f8ae6432ce3521
                        bf77e01912df0da5d6fad9f554a3d69b402866526e6914b5c78af847233d3482
                        598143dd6fc65a81df92cfe119f38b0d4f9d1a51a99aa569e42cdec9b42a0598
                        f5f0bbaa1bcd44c19c7614202e0aebaaefff7f3d197635e490bba81927ce491a
                        5810952593f8fd57a80f60bc3c0b2a7b10a0f9dd4930db8172bcb1642f6d0333
                        2a7d90ce1edc1f8054b5bd4f4760996bcd565bddd2c6dc8f54fc6da5e6fe80a2
                        248f920216b1bb836d7885a023d92edad5d20b0e47cf5beb2cbb1393c624eb3a
                        """
                    ),
                    valid: true
                ),
                Vector(
                    10,
                    message: hex("3130333539333331363638"),
                    signature: hex(
                        """
                        20c9d447ee65a4cf7883ab724df0c454814029c8178ddd25eaafab34344d6e06
                        877d5a7121af22c7e5333e2d4f2bdf42450b7b735c335ebdfb461f7b20dbb77c
                        68c449b7826ad14668e2103b636b300a675a9b3b1aca936420cf3fd8deb2ac8a
                        ec6528409f6419d8d5ac9ec2757ad4781e9cbda98912f4304710d3a89053ebfa
                        7a84353c86b0c48eea5a541af4644ffa21b766e738f0d94cc796004b625f244f
                        63c41666b2213317f778f0d9d7d09a1003cbe1b2bfef585f1580f941398059a0
                        9ec07ae35bb690728ce85c2e192d423a71b513008c29582b37df1f83e40a699c
                        88048aadd81211322b3c9bb449addb037c553551d7835e90d53f1a1883766d5b
                        """
                    ),
                    valid: true
                ),
                Vector(
                    11,
                    message: hex("33393439343031323135"),
                    signature: hex(
                        """
                        7c5e135d7670a57d8fd7a1c9c7b33a6e07a57d957f7a5d9594200eaa9647a1d4
                        60bbebc40e0036a7d7665ebaca9ffe3a166fa1411c704049975a5e46b4d4fa03
                        adbf69d1a18adf59505e6d2cfbb82d5d32b7e3dceb8542e9ed8c7ac248f9f7a8
                        4abf3f16e862726a4dd189c61d6979d85ba982db3a5b2903f38d2558cc115d64
                        81952506182a09e04ec257b19235f6c6e2c6587bedb90709298c142fa31742f4
                        01f22e2b4b446f9642b598cf43d4d29bd0934f4853ef70ec72b97f6bfb084f45
                        ea439c4dd8242d059bc3c1a851c67d94357f93587014b2860d7f195f7b6bfb39
                        afa712338c684f68501c5fb9a67dbb36544e6bae5f72dcc85815c2d4d70b5baa
                        """
                    ),
                    valid: true
                ),
                Vector(
                    12,
                    message: hex("31333434323933303739"),
                    signature: hex(
                        """
                        80ff5c8258bc0c74993dbdc0ba644e050cf47213a6a19bc83d5e4b2080adcca7
                        63a55918a7e19d85a0da38c5cc4c0b958884fc79578d4c91bc403756c6dc3537
                        40df2d0330f32e1ca91136933f2491c6e7e9a01ea7bcc87088d7863e048fe979
                        6d955ec7cf1d166ac36a431e4f858d93d8caebc6ff60a678d38ffc0c88e8ee0e
                        a655d4c1a46345556e4633ffdce68914c75a55f071d4e59a2eb0d6fb6fe4f28b
                        63adfc590a4f5fc72812dacc547fa0c4985620d4019083eef115dbddd673847b
                        79540a4bee6dc4ee8de267057e321c44aae047d7bef2302369cff291f6efa90d
                        de97672ec3cdf4953f27f26ce62e77251fbf5077fa986dab5213f1f94b19e127
                        """
                    ),
                    valid: true
                ),
                Vector(
                    13,
                    message: hex("33373036323131373132"),
                    signature: hex(
                        """
                        70eddb0b9cdacf82add0c58a154ff2c0ca5cbe2877dbac3e5596de69c686ac27
                        10a78caaf6492af18b42956c450dc4eb1a3e6fd669100d55e06b3428c6285254
                        291fab9c80634c6f9c874db77c2107db37720b43982d9763cf34f79283265dd7
                        0f03e444158e82709555db72fd7d13a004290140c80511985fc5ad275a72abfa
                        7ab878cf043e6694340ec6b3cbef5728f2c3c63747ff75906673be53800a7eac
                        17a47debac1c5a9dd36eebba9c23575ffe1ed4ccd2fd3a4b9902f563b17f2bd9
                        638d2348af175e1cb918a0681691a84444751750463325ebef2c40493f049c65
                        5077a70bf420b50917906315657178e7cfe607e9c22a23e67fb88590b753411c
                        """
                    ),
                    valid: true
                ),
                Vector(
                    14,
                    message: hex("333433363838373132"),
                    signature: hex(
                        """
                        0ff6e37a9aa03391e6ec8270b926c123c7e6853e01e4530382ae1e9067c2c447
                        f2d21ea4f6b8cffea5cdead0e7bbf4c26c07418397f7dd85f4bbac0376aa0995
                        74dbd3142081428762e0092388142b351483b67fd8abfb5b73f10383d33fc21a
                        eedc6a0e6f8a3d47f11c8b319425f9768cbbf498adee29e7d52611feff8596b1
                        ef21ebd203397d5842cacf570d79cf0b4308a32d0951a7fbf794b84e540cb52b
                        b076972f003ad59a35deb7af887bedfd26cc7b2bf334e242518978ff2e48224f
                        89c7894737bb835bc353f4c0139553d3aa4722d0cb15c5e0aca5f5eb91dc9f46
                        39aa81314038367c2779ba5521b250b5ada48ea3d2bc41a1680900bcf3cf66bb
                        """
                    ),
                    valid: true
                ),
                Vector(
                    15,
                    message: hex("31333531353330333730"),
                    signature: hex(
                        """
                        22bee45100f26f64d7d994187841d9eed5ae1af0601604b72ea005fae6e28cf0
                        ac2ddd9761046eda1ee55949820c5545a0af3fced402bdd463f43070da8a4dff
                        41531a0ce09b2eaa14bbd3713b79bdf00a144167cd2142df7aa8c5a24be69c4c
                        1a728cd04421183658726c5765b36701f0d61d26d062baec16eb59b1594a1853
                        63d8eff993ab9c6d5a5899199169ada44b77eba624c53bd7b745b053c55355da
                        88e6b83e74069d7d7e51964a0ad666ff027ec4792c6f139f1baaee769debc55a
                        bdcbfd22fe84d6d6c70a1cd14597e7e3c218b36f35f57d4b4dae3f1c1dee4332
                        59e961cf69c3e019438ab60dbdbae050519fc3620ff677d5ce9ed6fc43868e1b
                        """
                    ),
                    valid: true
                ),
                Vector(
                    16,
                    message: hex("36353533323033313236"),
                    signature: hex(
                        """
                        1b41b1021b3bd5fc186eed5c1d2a69f7e648d75a03b0fbd62104442c55a70781
                        2ef635c7269cfcb124f464d6532f28880b26f91b4f3f826207c0b25401ba1eed
                        2b4895737080085ade80f13620c20bce004a157e708f450bc615fd35c1d248ed
                        0f9cbfdc77222d847fa8143e85f3eddcddbb137bc7bdb2ceabadbff8aadee86a
                        aaa217a3533939fef1d6f5f3b5277d7f8ef1ca07194730edee92cc3fc9ade2fa
                        a603117e5ab812ad5a375429ebb913fb370eeeff362727c9bf2901cdf34c6d3f
                        03ca5adc849759ec2c8dd64fa24716af610749ce462f189a5c3c947e4cc65d66
                        983ea9efa2927dd4d9054c2e0b969428b18aab616d3f95d24d8a725d2686d10c
                        """
                    ),
                    valid: true
                ),
                Vector(
                    62,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        67d1d1c0a398148625317c3f5e44b738bdf461c27a59594b39ebb2aebef233c7
                        809379e54411411b82d2e7ac88f989b58373d532c758baea121878ce97594417
                        38d121881c1fa2d04421f02dd565b12770d844611ed1873a0b64d822709a6b78
                        d6d3892b294404bce6711001d6c3a54546c76a1d17819674b0be904497a233b4
                        66fe4becc832dee740f9ab79e5b9f5db0b0f9aac0084ba05cebf42303b5ca2ad
                        95e3d61b29ed6475545c02e93e7b0e118af92f5cddb1faeb2cbc23c9e69c120e
                        29df7fe31991e887b3b29e77688c60e80be65cccf3d7861a7a14c39e6a6e5645
                        568e2cc5e4a17b75db1dd415aadb45e112a9b582b2ff6e82a43d7a7347b7b56d
                        """
                    ),
                    valid: false
                ),
                Vector(
                    63,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        842348f2b2cdd4c72cda7dbec0fb8b114e419cbfc1ee1b7ce5d70ec56a833c4e
                        bc8c114dc3c92164b13f4692f236d6b88e5618b23af9fa979fe9b5d8eb228b1e
                        fd0da8e47b4c4042965c8b9f08eb9f6fdf7e472c88f532d4d851623b4bf99e02
                        1e82ef313c7d93179af810b70aaf929a395ece713d5fec3339e394210b56f1ed
                        f26dedfb04083bd24eb0d3ca117761f38319c3b97a9453993dafd3d2dd8c01cd
                        63117f8fda46f52565e4d7de9f718f1f23254c4f9ee77ad1414af4d4dcf959a8
                        9bef438329516cc9b79149db058d206e6d7c0133e7c870335f0490b8c569d787
                        443c4a84ff665dbc6f4353dec66f9c488a3f91071ce19553a7c156025f1f81b2
                        """
                    ),
                    valid: false
                ),
                Vector(
                    64,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        77c9dd7786f0b5cbe76f20abf24361f8979d3a6c6c122e798eda906b0b9700cd
                        2dd26e5286ddd39d07b7c24379cb40f8350354a36b0759bfade61d3d770702b5
                        8218c5dc64ddd0d5fce405a16fbc4de3a5fbe7737032605c06ac82e174619c30
                        04d24bbf22bd1ab3e4d432b4ae36c23573cbad845c16a1842e5de1a3bfa2f12d
                        3496a3114fda830dd6061cf538a4571fe088cc03dd7e8762fb08b84501843f5f
                        0362a4fb097d6fe9b96970c0c505d2f6a59754c42684908627fa8c734ecd587c
                        161de7b7bdd69924c0b4d06cb7db2a70dd9257876d1da1ed8cc00fa68279525c
                        346b7256c916ccf1df9386ff9d1eb27f0a5d83a00a2738fa2dbfaa500baea789
                        """
                    ),
                    valid: false
                ),
                Vector(
                    65,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        455221c385f769fedd123afa37a42b7477d6c3ed968ce44d4982c41ad29a3f59
                        baeb2b566dbacc91b423fbaec371f3809c20cad6afcc2b8df782e472c954cdef
                        fca49553f6eca58781894c67fed1d9326a53422f9642031b69ff45e6a826d18e
                        4241b5214231f7d252d4c640386a17c2a1839ba9c5a34e94b2b8f30fb259fa75
                        2339f134e54375a9a4f3a5dbd5f3fb93c38b59fc33a77dbdea9b8fab7c209e6f
                        403d188958b5fa5481bd225b266bee6761132104890c8c25f04583084eb01c26
                        6ccbca401617120c61a388cc683fdd5d195c8dcd48f4d1a9be80c07727f78a10
                        cd26359c8dd1d87614f8acac1506c5bba79b30c0af745c872433f17e8a52a94e
                        """
                    ),
                    valid: false
                ),
                Vector(
                    66,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        5d1f5b3ada8d4507a7447829f26764b9f794ccb4c287870b5c5aac649f9272fb
                        be22f064cb75e5b3813bf874c6977dc286ef1deddeee1a84a9302fbbc9c8f86e
                        c45eed5469bb85eed8618efdaf29ea4bc0a9cd0c0be71e82bdab6f15a9f7a637
                        f297e0b5ad4c7885bd27b89f4a52452f0176df3d266f9c13fc44d3fcc3e71e3c
                        c5ede3fe2555ff2bf2b72a2198af709e29c2f6f5ce44997c02ea7aebc9a33d0c
                        609ff0f586e753e585ee5052a0bf2f71247cf43ac244818c84347662338384d6
                        c1a4c9b9ebc14f912db688e658d453bb2082c8def4c440a6b25e03ea4459c1c9
                        bd5495e2ce9343439cbbf03affca63856cc50936d49cf2dcfc73679c9aa32e56
                        """
                    ),
                    valid: false
                ),
                Vector(
                    67,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        5e91b5dcbf02d6f19621d41a83dc8f15ea83c0edb83765ef029b0acac2e1ec89
                        18b1d2afe1fadf11c48d27594cb9c01fed79d90e5d5a8085c438450111aa7d9f
                        a39c2345b14fc3c2cb34128f86db5eb00bdf8dfe38d61f29a41fe31342e7aaef
                        cb4b122eb5d63c2f5c263c8df8450e9428ffef974d535818d51dc03a7d60c8b2
                        d16c999ae46d73ab40515fe601d9b89b1d09c6d60cd51639a97c1d211e097609
                        ba5e8c319c6fbd21b34a634ec8fb8971c5aae21c70b847a4539cc10dc314ddd8
                        a9629e8a0e51c66c0cb61fd1f7228c01c6769190abe9bac9a389780005001435
                        8594e0fb20dbb458b12aa1346826cc9f7e9c5352b073d62853dafe77c848cb1f
                        """
                    ),
                    valid: false
                ),
                Vector(
                    68,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        92ffe544edeba2213ed7d54488432dcd7cc1c71fd958acdc56c41fbbc8f1c16b
                        565b1595fd3b88c48ecce181f9cf6bcfef4636c2398ac06ef8088e14cbc97426
                        a501c05aa71a54a3329aa53a4f259c3299756a429a7baa7a50f78da8012e4fc2
                        32eec623145388d37c41e6cfbdb1afaabe38e31db381022a428b353d2c7f374c
                        58f10c551419b1c3bc455b6f66b75c26b5068861f8f96f3700ea37cbc0b4d3ff
                        6603a1c6308409d040aebeac2a661f94940122acef1771d44c5cab2455535421
                        451bb81d0656605f8df2d0ff29a07766092dff2fa20cf68ffee574bb4b2b0a3f
                        828670fe93d2de100ff0c9443319ec7283c242a617eab3d445b655ba674687e0
                        """
                    ),
                    valid: false
                ),
                Vector(
                    69,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        57e8cc1dc00c07383d89a79b5c8e4f5bde2a2ba55a3c7201b3291c4d805b1b2e
                        b36f8f326b542342da180abe508669bb6cc2dd54e327bc70c1e317ba93a0fd21
                        e7fce22a0c597c7420d1d5602ac43d9348ba3eba561f250e301ab955b0dc33e4
                        abde32946b9b3e86c8bf07a44646ca595960bb988fef04b2824967e9da8b0264
                        f1da0659373935313a574b5380f0b54ce1bc0dde423bd3a54f6ae5fafa772a55
                        c1c44eb6edffecf13e6e5e1edaf87a79e338577304141fbc44f0e9eeb286f553
                        f879addd6e12e436fa3af51ad53a72f2679f0ed102d504ee08706fe111eaee49
                        d880d1a0b91924b3b79968ed0f9bff446dac199ee89b158c074927d27b864498
                        """
                    ),
                    valid: false
                ),
                Vector(
                    70,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        5d8c3644e0e18da9d81ba3fd33436e4379d3c3fa8127b41f2eb901836b31a78f
                        0954d3287d452887ee3a285701a920b0f6fb8da0e017c7bcbe59cb9bf5d5aacb
                        1032cdc4ddd85492c0638519a4694f686e77305d138b9d3491460f408abb8abf
                        d7e3622aff5a4a96b383ff87560e9be962aa4696be3668645e6a43b460b18c93
                        af0578a8de3b4d2fc657376c7ec9a23c473a81ac57da1262b47204c13f5befc0
                        ce2b4339b83999cbedafa334ddc73624eae8b7002c082d8ca7064b6963b443ae
                        32b2a16fcdb4ad5e8c9b8073305ac4c14fe0c29514320d09b6e48ddea9f3e02c
                        f3273f5cb5871a0bb81a935606b7fe56bebe410c5afea5a8af3c426b72cd291a
                        """
                    ),
                    valid: false
                ),
                Vector(
                    71,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        563e94111eade9526d1f2e93da16ee171273291abfb90aeb94ae7b95f1639594
                        9ef3d3f0994852de035cebf8cd002b76579d0758325c6750ffc917be419174d2
                        55a2b798ce287f6240a97d4fcae47e88308658898ce37407e9684caca197c46e
                        c9f66a0ba4e8aecf6a7ae749304fddf1ec4155a17de5d01117a3cbf2a34fa77d
                        0556a39451b697c869e6fab3283541816bd6c7520b5eb0ee6b592a19331ffccc
                        dcaa403f4f25e732a847ff260ec40ecfb52abc6f65f95d21715acd2c0dadb23d
                        7e1c0fa8cac3e60c6f19b430f9c252ce1f392cd2f7bc87a4be0a4dc0b7f909af
                        a7c25ed1b5be611bf86a648592786385f02c345eaedd03c4b0bb5bb758254d9d
                        """
                    ),
                    valid: false
                ),
                Vector(
                    72,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        09a166092799e0dcc9b4e758223012162cc0d8560b77833412c1bd37c8b0ee52
                        60fd79e25a5dd1fa6a78134b26c85b4643f8992a933990f1505d0309bdea2bc4
                        1418e32f9966163730d805fa688e93f3aa5a8f01dc1095556b612218932ee15f
                        72cb6033d3cdfb44d67fe53abf255180a521f7d5392c3b0ea864c4daed26ce90
                        03f1b62cfa8333ca201a5ab3b78958a4b706a45763152e2b7b7006991ea80a7f
                        06aa1b7ed23e72a9ea0f4d987588189124647318bee2a7f0a420a21d5c7763b5
                        0d2f1ffc6a3d692c840fe6004707a9990c29bb0e069b03702a8d25f4d4f54b95
                        68a7ff96d078d9c2ad9b51b625b968893c66b92d96031d4a10a95b98bbcdeaeb
                        """
                    ),
                    valid: false
                ),
                Vector(
                    75,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        37487b948dac95a1e57bf1ac40888b8e074cf9db9c9825e7b7267d3b105a8c67
                        cb9b33c0e5fd641836798f41b8b1f024b13243da4fa5e527098337e5cac41e05
                        23a28fb135ae060e7c1e4eb9556222bc43bf1659f65a2a2db108ac9b7c9942a5
                        658fcbca5622c115e34ead883ea4ef03f7f62990f282fa791b04489053771329
                        a482467cba8a13ad98f27ff7b61c24a452e085d432130b7259e59b2866e55320
                        119b21e3c706f3596ec174517c43cdbe957e012b573961b1fa925373945ab320
                        9a1007d197e1e9301dd0afa485acf6643ba0587a69f7c44bdf1e53c32f05a3b9
                        6db0c462509c292d7de09a6c78ebf1131453d37ab037176011296730f57cda97
                        """
                    ),
                    valid: false
                ),
                Vector(
                    76,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        241a3a7569210a47b83125fb67039a68d9859b971a49af62bfd4bde01e3b955a
                        b166bba5165657fbfa519573027ef1a0f40cf7533f941d64e09fcfcc35cdd564
                        c1ee0823166dfc054ed93e01c5831c036920335d8b8daa32220dd5c0b6a071f0
                        8d19411c6418aaa9883375587b19f0720e79f184535d7ed8c5360e667ade541c
                        1ddbf9c0629255d8d286eae8defd34f000a3be1fa7fea65a4cd4f64b11c64180
                        6fa57d67b4c6b7b49892f38dc5d13abdabfaa6cb91ed6022d4fb467cdb6046b1
                        3fcc8142a97bc34eddd045796f4e19b1885d04c51f53e5bc0c272678990aea50
                        a124274cdf048ecdb7074ca86f36841a7ade80a8aec6a653a0292c82a1b5c678
                        """
                    ),
                    valid: false
                ),
                Vector(
                    77,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        484d71be451d1f3667e01f3e7f1a80db9764f751ca87ffc6352953a773f6519e
                        8a0f210d6d43b417670d9c0ce3c11a668cc83394a5e2d7bcd4ae98e50ed26c0a
                        b66b41ad2e28fa703f2da04db0963875842d90a77899642dc297cf37a76fdb00
                        7a990c5b7af83e264be9323149fb680acb69a19e0c5aa949c2094e0a18abfa1b
                        199b73363654638d86f9abe73a678ff0a41f6b702b70ea1aedb287add79b9a7f
                        4a97535d0db46c05983072481dbe43fe6dfe33229ca1aec42e19afeb5bd35f1e
                        44264c1fc6c18fddc95fadf1b1676f185e5b55f9a2bfe6b6d40289f240633513
                        828a7b967748bbf0ccd1d3fb9f6240f31790a789d8c709c278ddbb0f706778b5
                        """
                    ),
                    valid: false
                ),
                Vector(
                    78,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        3f27e0fafc57629ccc0432827187766a30537e821a2fcd5f1088100d4d8b6a6a
                        9ce950f51102e3b55167d4b49e0b6a306e0fdf90837d0630859093e90a94fa56
                        4b7a4a82f4ccb772377e07a2b5a6873d98bf665c92df1ce7cbdb583cda83947b
                        3c9c3df5b3807b470f23f8d08df9fba78e13d6b635f9f59d2d4baa34831dc6c3
                        e5a29695645b1ed50f3a3389e9e119de765e6d7daaff0b454eadd10f445e402b
                        f3cf4d14f4d16c2d9e4fb5571cea7929d53019d414d118e82d491bf3fb3bd742
                        7abd6eb48a0ed277221c42840eaa1fd5e7ce658f7763099c1d59431e498cb583
                        57a659aea8e181ec0fb5ad8a55d1c0f129500a25b85cbcc8733fa3dfa9ea30a4
                        """
                    ),
                    valid: false
                ),
                Vector(
                    79,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        006e3f343b22fbf5cce816efbfe06636c1619632665591f9b1fd2bd0aaac9a0f
                        776c501d7a232fd2edcc12ac63b3b56aa12ae87982c1997e5ac5fd50f6a5c350
                        e6e84fc17d2149547babc4830f8c2eef1885e4bfb15c9b73322b693ea74eabf4
                        3e5050c477c0e75ecf75cfe487f41f4a2df4972a16e0580d57946d504fb073f2
                        3ea691086e5bc40e2b2e1dd653f2ab201ad609fd06983a5cebb98678c0391505
                        63f6c944bd6558b422de25b9720887d97ef63b34cdee0139391c48558941ba94
                        bdc0c22e605dd9cae669406c3ddb361787ec6437c87a688b0c64f0290b1bc0ce
                        17466592a48b83b27f0442bdb15ef753ad56eaabeb08bb3b7ace7f9620fea113
                        """
                    ),
                    valid: false
                ),
                Vector(
                    80,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        838d0ad34f2393aec53682ed48f937a458a32216a74dcc4a1e591a538119c3b5
                        6cad78b1c4b722948373c51c04a50e46fb5f3034f43c5d260364617e6f03af7d
                        75d66baf3dfa1ca94e75e77d304c63ea5015cdd7fb1e1cdfbd6b5ebef2b2addf
                        697f14c97cf9b5cbb1bab7f612b3a428d32cefbb788bdb70729e53d5b8cd14f5
                        86aa2b9410bbae2d093bd11f491469479eb640847514d72269cddab484d882aa
                        a9761839aca9851b3d409211de83df742674d6305cc3a71143fa5077bce9d3c8
                        da1f6da0df5c271f048ba589e5c34a23ef12747299d9dc4299589364f2137ace
                        59781e3f01011ae145a5e1af20c74516e0b56d729e49b3de310c197e7a760efa
                        """
                    ),
                    valid: false
                ),
                Vector(
                    81,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        6b19a03c774e1c3c24ea889b552e99fe0068a6cda022d5ccb6d75a447cfa0b16
                        b5b144208dd407e440230ffaad4f12a0746da108dab5d4f162bdc9b24dc68a2e
                        9e077ef5702472c4ceaa89c29cac41b4782b92f6c87e014df2483580cadf2b45
                        5f823fe12c9c79a155ea32a9f1ed120fe0f13b10ab4792fd94b99e0aa6ffd27c
                        04ef7088e3cb935436529650894fee6b5b78e0bb5aa59ee7bbb2fb46af784e2c
                        33eb76a12cdd7d0087a081d82d3e466a381dd37d25d3b4a92756723cb1f1f49d
                        0481d12baa21ff77c0291f902682226d99d77d36bfe58d1825988c97d9d00e15
                        ab48c9919583fd60593fa93ab1ca8e7dabaa912f6535bbb05e82bbfaa8537b0e
                        """
                    ),
                    valid: false
                ),
                Vector(
                    82,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        682673d7c98ae70039e9f259275c884da7c77136e06d47e8af72f82a09614a08
                        ed125c6d3a80f701a61dc2ad967e9637662bf40b48543e5b620daf37e3088d2a
                        54a8c5147ef99227cd5cfd0a478d1fd1ec62c495cb89046df756908621099913
                        aa4142c3dba2a62de6a8899f0acc7932e33581d4102020423a99876777c59292
                        d597428f50b846a39d709d38c3a842f9a9531f26dc2a11f518950eee92560fb6
                        b6667a113237a3e6d7bdae48bafc90a76a6839b97e6301e546f5b136ff23d662
                        593f74920dccb56d47fea557adca4b36820469425cdd4071ade7c5c14f365ba4
                        e0da97cdd62cec66fdc724d3f309b6297c1c84091a74d656b4b030787df593b0
                        """
                    ),
                    valid: false
                ),
                Vector(
                    83,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        1452cef4f4e0d46ca8caf3a628074f7ed0acafd0a16c4c4c423cd361cd61319d
                        5e912b162bb2b7326e56e20d5f9814d6339e0cc44da9ba1be28e473880b6276a
                        86b8cdfd91d2f5fa830024b842834bcf2d425c48b5a58464b7a3111f55ade2d3
                        b9cdb958392efd559f6b6136cd158e157faa4b7ee86a3457dcdbd877b82d53c2
                        3d6e71488e554574b78f0be72da8d4160aee680ce485f9fa544562a12a893285
                        60a773ff25138decf4200e2558e3b5a364a4372cd1f64fb25887b8c2b3938aca
                        10d8727535d0eb0b73af2b7ad70656f97c5c1a97d3e2c2d1cd2732c5fe8fdc5b
                        a6f554bd5190a54742313a6175db2a77d36d24934dc056d66cc6bd83abac61e0
                        """
                    ),
                    valid: false
                ),
                Vector(
                    84,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        2f5ab041e87b74c0ffa6f5b0a4c5ec8d0ee3d2357a0fd2face275dbc6b50a230
                        f2108b4b37fa45d5bb1211fb26b96d315cec9391d198ad7713faf3c4fb60806c
                        be6378c7a08c2e75a67848ca98c80a02680650eda98ff0c818f1e7af9ff3a323
                        6150699a4c900c394c2a00ea65b39fea873504898c6fced5e4520bf3d69a11de
                        bd3e66ad681b7d03bbca940fbc809f03f99079d0f24f31cdc76afab73ec0b4f5
                        baff4437b0a304a8893cf593bcf47b2f63a401f1b456f1741b3b3641e3154e6f
                        4bc035723fc3532ee22d4f65a3963c1b278c1a9a8ce7e04876e8c327a70463e3
                        785b9a5aa5b4a50cb4e35d92085172a61cc5407af2752a59d06b58a242926328
                        """
                    ),
                    valid: false
                ),
                Vector(
                    85,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        83d3f4b18d2653189572e75e9b4464292ca649591a82b1569ce13838c245da67
                        371b1ea78e4215eba8de713411ff060a980405f0bad99546989153017a380f9c
                        7b566500fdd5a15830eb0c5f4723e341391268933a41311e9832b340efbc2cff
                        b4baa9c5dd47783eac81a41e3d6336572d38b034dfe5ef4b94e5c3f903cf3e8e
                        0a3c2c59cfd13f99f696b0fbfe71368cda5a1d28bad1af3c8976e3f6c1bac087
                        07d2684f6d55c2ed4b433c9efde91b206e0842e534be7e88fa219763b960d9d5
                        a43a479990aa9732661693b9e4da89a7bb5dda878ae43f5e1a11944f7a5c6efa
                        d600ddd13a148c1fc8fd2574b9667342c73f2a8b96511a5f75cb1ce486b9df81
                        """
                    ),
                    valid: false
                ),
                Vector(
                    86,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        31ce7ca597f76ab95d47563f728ff93bf43d9864e5bd1229b824ae26b5a13c79
                        f6f7957217b37e1af0537fea81616187ff08a0d5c98a92da8dba61bc5c14da33
                        21fd1146d83c2cbd0ec0687d81f6d7349f5a0cab0840e22cbfa83f02a79d321f
                        f88830d47d4842c0b032c27a181ac06a42cd0bfedaf75f2daa53f64eacb59865
                        45bcf150b8d433e66b698f2553f9da259bec319d8c0cec05d9c320e7300463d4
                        1eb077028c1e0a7d6d87d4dddf54c5b78d6a15e4527e37110b9b9ad2f3b2dd0d
                        b591227d41cc9f26f2349581dd89e0ba639d0cf9f8c86fe819dbadc688522b58
                        d7284caabf843e7143395255e9a0d710ffbef6ad13f6a9361e20d2f6f5a414f5
                        """
                    ),
                    valid: false
                ),
                Vector(
                    87,
                    message: hex("313233343030"),
                    signature: hex(
                        """
                        5798785187910703680cb2109f492c3f0a91b4a8f11d3da775aba891eedec3d7
                        6fd30a939f5d7a2baf7290c573e886cec8ecec0b1598f2cd169d53b4abf8accc
                        09709187f32a12c80fdb42ed98d9e98b0923828f0e38acc338234f7b7a0ee377
                        644a655f48816ea4a5bff0f6d63c3945dc3aaf921e9404864594bc323c1f3ef4
                        2f9361ed6cb8fcff2994293e17865e2fad2d885277251fa24d7e7aacebc48d61
                        c3b48047dd7c99826b3105d2f820cd62404cad5d758da461af67677e39e55086
                        d8fa52ea0334bc3b77f95191ffacd28ead07a34e4672577c4c65b5bb9d5f9cab
                        6e1f1242216291b69a0c98714452f01f37722ff26589734cf6020c5ac9196374
                        """
                    ),
                    valid: false
                ),
            ]
            for vector in vectors {
                #expect(scheme.verify(vector.signature, for: vector.message, key: key) == vector.valid, "case \(vector.id)")
                count += 1
            }
        }
        #expect(count == 40)
    }
}
