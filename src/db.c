/* Copyright 2023 Ian Boisvert */
#include "pwsafe.h"
#include "pwsafe_priv.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <ctype.h>
#include <stddef.h>
#include <openssl/rand.h>
#include <errno.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <io.h>
#include <fcntl.h>
#include <sys/stat.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

// IMB 2023-01-01 Most of the code here is
// adapted from code by Nicolas Dade https://github.com/nsd20463/pwsafe

// Prevent memset from being optimized out
volatile fmemset memset_func = memset;

static const char * const PWSAFE_V2_NAME_MAGIC = 
    " !!!Version 2 File Format!!! Please upgrade to PasswordSafe 2.0 or later";
static const char * const PWSAFE_V2_PASSWORD_MAGIC = "2.0";

static const int MAX_RECORD_COUNT = 1000000;  // For sanity checks
// Longest field value accepted when reading or writing (sanity check)
#define MAX_FIELD_LEN (64 * 1024)

// Forward decls
static PwsDbField *alloc_field(uint8_t type, char *value);
static void free_fields(PwsDbField *p);

const char *pws_get_version()
{
    return LIBPWSAFE_VERSION;
}

static inline void set_rc(int *prc, int rc)
{
    if (prc) *prc = rc;
}

static void init_pdb(PwsDb *pdb)
{
    pdb->db_vers = -1;
    pdb->db_file = NULL;
    memset_func(&pdb->db_header, 0, sizeof(Header));
}

PwsDbRecord *alloc_record()
{
    PwsDbRecord *p = malloc(sizeof(PwsDbRecord));
    if (p)
    {
        p->next = NULL;
        p->fields = NULL;
    }
    return p;
}

static PwsDbField *alloc_field(uint8_t type, char *value)
{
    PwsDbField *p = malloc(sizeof(PwsDbField));
    if (p)
    {
        p->type = type;
        p->value = value;
        p->next = NULL;
    }
    return p;
}

static void free_fields(PwsDbField *p)
{
    while (p != NULL)
    {
        PwsDbField *pnext = p->next;
        if (p->value)
        {
            // Every value holds only zeros after its terminating NUL
            // (see db_read_next_field()), so zeroing strlen() bytes clears it
            size_t len = strlen(p->value);
            memset_func(p->value, 0, len);
            free(p->value);
        }
        memset_func(p, 0, sizeof(*p));
        free(p);
        p = pnext;
    }
}

static void free_record(PwsDbRecord *p)
{
    free_fields(p->fields);
    memset_func(p, 0, sizeof(*p));
    free(p);
}

static bool db_read_header(FILE *f, Header *h, int *rc)
{
    assert(f);
    assert(h);
    set_rc(rc, PRC_ERR_READ);

    if (fread(h->random, 1, sizeof(h->random), f) != sizeof(h->random)
        || fread(h->hash, 1, sizeof(h->hash), f) != sizeof(h->hash)
        || fread(h->salt, 1, sizeof(h->salt), f) != sizeof(h->salt)
        || fread(h->iv, 1, sizeof(h->iv), f) != sizeof(h->iv))
    {
        return false;
    }
    set_rc(rc, PRC_SUCCESS);
    return true;
}

static bool db_write_header(PwsDb *pdb, int *rc)
{
    assert(pdb);
    FILE *f = pdb->db_file;
    Header *h = &pdb->db_header;
    set_rc(rc, PRC_ERR_WRITE);

    if (fwrite(h->random, 1, sizeof(h->random), f) != sizeof(h->random)
        || fwrite(h->hash, 1, sizeof(h->hash), f) != sizeof(h->hash)
        || fwrite(h->salt, 1, sizeof(h->salt), f) != sizeof(h->salt)
        || fwrite(h->iv, 1, sizeof(h->iv), f) != sizeof(h->iv))
    {
        return false;
    }
    set_rc(rc, PRC_SUCCESS);
    return true;
}

/**
 * Hash function for random data block in db header
*/
static void generate_hash(Block input, uint8_t output[SHA1_DIGEST_SIZE], const char *pw)
{
    // generate test hash from random and passphrase
    // I am mystified as to why Bruce uses these extra 2 zero bytes in the hashes
    SHA_CTX sha_ctx;
    SHA1_Init(&sha_ctx);
    SHA1_Update(&sha_ctx, input, BLOCK_SIZE);
    static const unsigned char zeros[2] = {0, 0};
    SHA1_Update(&sha_ctx, zeros, sizeof(zeros));
    size_t pw_len = strlen(pw);
    SHA1_Update(&sha_ctx, (const uint8_t *)pw, pw_len);
    unsigned char key[SHA1_DIGEST_SIZE];
    SHA1_Final(key, &sha_ctx);

    BF_KEY bf_ctx;
    BF_set_key(&bf_ctx, sizeof(key), key);

    Block block;
    memcpy(&block, input, BLOCK_SIZE);

    // We must swap byte order before and after encrypt to mimic passwordsafe,
    // which assumes little-endian i386 while Blowfish operates on big-endian words
    // TODO: test this on a big-endian machine
    swap_byte_order(block);

    // to mimic passwordsafe I use BF_encrypt() directly, but that means I have to pretend that I am on a little-endian
    // machine b/c passwordsafe assumes a i386
    for (int i = 0; i < 1000; ++i)
        BF_ecb_encrypt((const uint8_t *)&block, (uint8_t *)&block, &bf_ctx, BF_ENCRYPT);

    swap_byte_order(block);

    // Now comes a sad part: I have to hack to mimic the original passwordsafe which contains what I believe
    // is a bug. passwordsafe used its own blowfish and sha1 libraries, and its version of SHA1Final()
    // memset the sha context to 0's. However the passwordsafe code went ahead and performed a
    // SHA1Update on that zero'ed context. This of course did not crash anything, but it is not
    // a real sha hash b/c the initial state of a real sha1 is not all zeros. Also we end up only
    // hashing 8 bytes of stuff, so there are not 20 bytes of randomness in the result.
    // The good thing is we are hashing something which is already well hashed, so I doubt this
    // opened up any holes. But it does show that one should always step the program in a debugger
    // and watch what the variables are doing; sometimes it is eye opening!
    SHA1_Init(&sha_ctx);
    // Zero the SHA1 state (h0..h4) to replicate the passwordsafe bug described above
    sha_ctx.h0 = sha_ctx.h1 = sha_ctx.h2 = sha_ctx.h3 = sha_ctx.h4 = 0;
    SHA1_Update(&sha_ctx, (const uint8_t *)block, BLOCK_SIZE);
    SHA1_Update(&sha_ctx, zeros, sizeof(zeros));
    SHA1_Final(output, &sha_ctx);

    memset_func(key, 0, sizeof(key));
    memset_func(&bf_ctx, 0, sizeof(bf_ctx));
    memset_func(&sha_ctx, 0, sizeof(sha_ctx));
    memset_func(block, 0, sizeof(block));
}

static inline bool generate_random(uint8_t *buf, size_t len)
{
    return RAND_bytes(buf, (int)len) == 1;
}

/**
 * Initialize a new database header
*/
bool db_init_header(Header *h, const char *pw, int *rc)
{
    assert(h);
    assert(pw);
    assert(strlen(pw) > 0);

    memset_func(h, 0, sizeof(*h));

    // Generate random data used to check password
    if (!generate_random(h->random, sizeof(h->random))
        || !generate_random(h->salt, sizeof(h->salt))
        || !generate_random(h->iv, sizeof(h->iv)))
    {
        set_rc(rc, PRC_ERR_INIT_RANDOM);
        return false;
    }

    generate_hash(h->random, h->hash, pw);
    return true;

}

bool db_check_password(Header *h, const char *pw, int *rc)
{
    unsigned char test_hash[SHA1_DIGEST_SIZE];
    generate_hash(h->random, test_hash, pw);

    bool equal = memcmp(test_hash, h->hash, sizeof(h->hash)) == 0 ? true : false;

    memset_func(test_hash, 0, sizeof(test_hash));

    if (!equal)
        set_rc(rc, PRC_ERR_INCORRECT_PW);

    return equal;
}

const char *pws_rec_get_field(const PwsDbRecord *record, PwsFieldType ft)
{
    if (record == NULL)
    {
        return NULL;
    }
    const PwsDbField *field = record->fields;
    while (field != NULL && field->type != ft)
    {
        field = field->next;
    }
    const char *retval = NULL;
    if (field)
    {
        retval = field->value;
    }
    return retval;
}
static inline const char *rec_get_title(const PwsDbRecord *record)
{
    return pws_rec_get_field(record, FT_TITLE);
}
static inline const char *rec_get_uuid(const PwsDbRecord *record)
{
    return pws_rec_get_field(record, FT_UUID);
}

void db_decode_block(PwsDb *pdb, Block block)
{
    Block cipher_block;
    memcpy(cipher_block, block, BLOCK_SIZE);

    // I believe that the reason that byte-ordering is required
    // is because the blowfish implementation used in the original passwordsafe
    // operated on assumed little-endian 32-bit ints and not arrays of bytes
    swap_byte_order(block);
    BF_ecb_encrypt((const uint8_t *)block, (uint8_t *)block, &pdb->bf_ctx, BF_DECRYPT);
    swap_byte_order(block);

    const uint8_t *cbc = pdb->cbc;
    for (size_t i = 0; i < BLOCK_SIZE; ++i)
    {
        block[i] = block[i] ^ cbc[i];
    }
    memcpy(pdb->cbc, cipher_block, BLOCK_SIZE);

    zero_block(cipher_block);
}

void db_encode_block(PwsDb *pdb, Block block)
{
    const uint8_t *cbc = pdb->cbc;
    for (size_t i = 0; i < BLOCK_SIZE; ++i)
    {
        block[i] = block[i] ^ cbc[i];
    }

    swap_byte_order(block);
    BF_ecb_encrypt((const uint8_t *)block, (uint8_t *)block, &pdb->bf_ctx, BF_ENCRYPT);
    swap_byte_order(block);

    memcpy(pdb->cbc, block, BLOCK_SIZE);
}

static bool db_read_block(PwsDb *pdb, Block block, int *rc)
{
    assert(pdb);

    FILE *f = pdb->db_file;
    size_t len = fread(block, 1, BLOCK_SIZE, f);
    if (len != BLOCK_SIZE)
    {
        if (feof(f))
        {
            set_rc(rc, PRC_ERR_EOF);
        }
        else
        {
            set_rc(rc, PRC_ERR_READ);
        }
        return false;
    }

    db_decode_block(pdb, block);

    return true;
}

static bool db_write_block(PwsDb *pdb, Block block, int *rc)
{
    assert(pdb);
    assert(block);

    db_encode_block(pdb, block);

    FILE *f = pdb->db_file;
    size_t len = fwrite(block, 1, BLOCK_SIZE, f);
    if (len != BLOCK_SIZE)
    {
        set_rc(rc, PRC_ERR_WRITE);
        return false;
    }

    return true;
}

static bool db_read_next_field(PwsDb *pdb, PwsDbField **field, int *rc)
{
    assert(field);
    *field = NULL;

    Block block;
    if (!db_read_block(pdb, block, rc))
    {
        return false;
    }
    block_le_to_sys(block);

    uint8_t type;
    char *str;

    type = block[4];
    int32_t len;
    memcpy(&len, block, sizeof(len));
    if (len < 0 || len > MAX_FIELD_LEN)
    {
        set_rc(rc, PRC_ERR_CORRUPT_DB);
        return false;
    }

    const size_t uuid_len = 32;
    size_t nblocks = (len + BLOCK_SIZE - 1) / BLOCK_SIZE;
    // Always read at least one block
    if (nblocks < 1) nblocks = 1;
    size_t alloc_len = nblocks*BLOCK_SIZE + 1;
    // A UUID is converted in place to a hex string of uuid_len chars,
    // so make sure the buffer is big enough and zero-filled even if the
    // stored field is shorter than 16 bytes
    if (type == FT_UUID && alloc_len < uuid_len + 1)
    {
        alloc_len = uuid_len + 1;
    }
    str = calloc(alloc_len, 1);
    if (!str)
    {
        set_rc(rc, PRC_ERR_ALLOC);
        return false;
    }

    for (size_t i = 0; i < nblocks; ++i)
    {
        if (!db_read_block(pdb, block, rc))
        {
            memset_func(str, 0, alloc_len);
            free(str);
            memset_func(block, 0, sizeof(block));
            if (rc && *rc == PRC_ERR_EOF)
            {
                set_rc(rc, PRC_ERR_CORRUPT_DB);
            }
            return false;
        }
        memcpy(str + i * BLOCK_SIZE, block, BLOCK_SIZE);
    }
    memset_func(block, 0, sizeof(block));
    str[len] = 0;

    // UUID is stored in the database in binary,
    // convert to text for convenience
    if (type == FT_UUID)
    {
        uuid_bin_to_hex((unsigned char *)str, str, uuid_len/2);
        str[uuid_len] = 0;
    }

    // free_fields() zeroes strlen(value) bytes, so zero everything after the
    // value now: anything after an embedded NUL, and the padding of the last
    // block, are decrypted plaintext too
    const size_t used = strlen(str);
    memset_func(str + used, 0, alloc_len - used);

    *field = alloc_field(type, str);
    if (!*field)
    {
        set_rc(rc, PRC_ERR_ALLOC);
        memset_func(str, 0, alloc_len);
        free(str);
        return false;
    }

    return true;
}

static bool db_write_next_field_values(PwsDb *pdb, const PwsFieldType type, const char *value, int *rc)
{
    assert(pdb);

    // Fields with no value are silently ignored (see pws_db_write)
    if (!value) return true;

    const char *p = NULL;

    // UUID is stored in the database in binary,
    // convert from text
    const size_t uuid_len = 16;
    char uuid[16];
    if (type == FT_UUID)
    {
        if (strlen(value) != uuid_len*2
            || !uuid_hex_to_bin(value, (unsigned char *)uuid, uuid_len))
        {
            set_rc(rc, PRC_ERR_INVALID_ARG);
            return false;
        }
        p = uuid;
    }
    else
    {
        // The reader rejects longer fields as corrupt, so never write one
        if (strlen(value) > MAX_FIELD_LEN)
        {
            set_rc(rc, PRC_ERR_INVALID_ARG);
            return false;
        }
        p = value;
    }

    const uint32_t len = (type == FT_UUID) ? (uint32_t)uuid_len : (uint32_t)strlen(value);

    Block block;
    make_block_le(block, type, len);

    if (!db_write_block(pdb, block, rc))
        return false;

    // Write all full blocks except the last one
    size_t offset = 0;
    for ( ; offset + BLOCK_SIZE < len; offset += BLOCK_SIZE)
    {
        memcpy(block, p + offset, BLOCK_SIZE);
        if (!db_write_block(pdb, block, rc))
            return false;
    }
    // Pad string out to multiple of block length
    zero_block(block);
    if (len > offset)
    {
        memcpy(block, p + offset, len - offset);
    }
    // Always write at least one block
    if (!db_write_block(pdb, block, rc))
        return false;

    return true;
}

static bool db_write_next_field(PwsDb *pdb, const PwsDbField *field, int *rc)
{
    return db_write_next_field_values(pdb, field->type, field->value, rc);
}

static const char SPLIT_CHAR = '\xAD';
static const char DEFAULT_USER_CHAR = '\xA0';

static bool db_read_next_v1_record(PwsDb *pdb, PwsDbField** fields, int *rc)
{
    assert(fields);
    PwsDbField *phead = NULL, *p = NULL;

    bool status = db_read_next_field(pdb, &p, rc);
    if (status)
    {
        p->type = FT_NAME;
        phead = p;

        const char *name = p->value;
        const char *pos = strchr(name, SPLIT_CHAR);
        if (!pos) 
        {
            pos = strchr(name, DEFAULT_USER_CHAR);
        }
        if (!pos)
        {
            // no magic split chars; assume this is a very old database that contains no login field
            pos = name + strlen(name);
        }

        p = alloc_field(FT_TITLE, NULL);
        if (!p)
        {
            set_rc(rc, PRC_ERR_ALLOC);
            status = false;
            goto done;
        }
        // Link immediately so the field is freed by the caller on failure
        p->next = phead;
        phead = p;
        size_t len = pos - name;
        p->value = malloc(len+1);
        if (!p->value)
        {
            set_rc(rc, PRC_ERR_ALLOC);
            status = false;
            goto done;
        }
        memcpy(p->value, name, len);
        trim_right(p->value, p->value+len);

        /*
         * IMB 2023-01-10 From Rony Shapiro
         * https://github.com/pwsafe/pwsafe/blob/master/docs/formatV1.txt
         * Apparently as a hack to upgrade from previous versions, the Name field
         * is actually two fields, "Title" and "Username", separated by
         * SPLTCHR. Furthermore, if the Username is DEFUSERCHR, then it is
         * replaced by the user's "default user name", as specified in
         * options. It works, but is not a pretty sight.
        */
        if (*pos == SPLIT_CHAR || *pos == DEFAULT_USER_CHAR)
        {
            const char split = *pos;
            p = alloc_field(FT_USER, /*value*/NULL);
            if (!p)
            {
                set_rc(rc, PRC_ERR_ALLOC);
                status = false;
                goto done;
            }
            p->next = phead;
            phead = p;
            if (split == SPLIT_CHAR)
            {
                // split name_login if it contains the magic split char
                // skip leading whitespace after the split char
                while (is_ws(*++pos)) ;
                size_t len = strlen(pos);
                p->value = malloc(len+1);
                if (!p->value)
                {
                    set_rc(rc, PRC_ERR_ALLOC);
                    status = false;
                    goto done;
                }
                memcpy(p->value, pos, len);
                trim_right(p->value, p->value+len);
            }
            else //if (*pos == DEFAULT_USER_CHAR)
            {
                // this entry uses the default login. this is not part of the database; 
                // instead it is part of the configuration, or in our case, $USER
                const char *default_user = get_default_user();
                size_t len = strlen(default_user);
                p->value = malloc(len+1);
                if (!p->value)
                {
                    set_rc(rc, PRC_ERR_ALLOC);
                    status = false;
                    goto done;
                }
                memcpy(p->value, default_user, len+1);
                trim_right(p->value, p->value+len);
            }
        }
    }
    if (status)
    {
        status = db_read_next_field(pdb, &p, rc);
        if (status)
        {
            p->type = FT_PASSWORD;
            p->next = phead;
            phead = p;
        }
    }
    if (status)
    {
        status = db_read_next_field(pdb, &p, rc);
        if (status)
        {
            p->type = FT_NOTES;
            p->next = phead;
            phead = p;
        }
    }
    if (!status && phead != NULL && rc && *rc == PRC_ERR_EOF)
    {
        // EOF part way through a record means the file is truncated
        set_rc(rc, PRC_ERR_CORRUPT_DB);
    }

done:
    *fields = phead;
    return status;
}

static bool db_read_next_v2_record(PwsDb *pdb, PwsDbField** fields, int *rc)
{
    assert(fields);

    bool status = true;
    PwsDbField *phead = NULL;

    size_t count = 0;
    while (status && ++count < FT_END)
    {
        PwsDbField *pfield = NULL;
        status = db_read_next_field(pdb, &pfield, rc);
        if (status)
        {
            if (pfield->type == FT_END) 
            {
                free_fields(pfield);
                goto done;
            }
            pfield->next = phead;
            phead = pfield;
        }
        else if (phead != NULL && rc && *rc == PRC_ERR_EOF)
        {
            // EOF part way through a record (before its FT_END field)
            // means the file is truncated
            set_rc(rc, PRC_ERR_CORRUPT_DB);
        }
    }
    if (count == FT_END)
    {
        // We've read too many fields for a single record,
        // something is not right
        set_rc(rc, PRC_ERR_CORRUPT_DB);
        status = false;
    }

done:
    *fields = phead;
    return status;
}

static bool db_write_next_v1_record(PwsDb *pdb, const char *name, const char *password, const char *notes, int *rc)
{
    assert(pdb);
    assert(name);
    assert(password);
    assert(notes);

    // It would seem that version 1x of Password Safe did not use the 
    // high 32 bits of the block--type is always zero
    bool status = db_write_next_field_values(pdb, /*type*/0, name, rc);
    if (status)
    {
        status = db_write_next_field_values(pdb, /*type*/0, password, rc);
    }
    if (status)
    {
        status = db_write_next_field_values(pdb, /*type*/0, notes, rc);
    }
    return status;
}

// Field record that terminates list of fields
static const PwsDbField DB_FIELD_END = {NULL, FT_END, ""};

/**
 * \param extras Field that will be written into the database record
 *               after the fields that are contained in the record
 * \note The `extras` parameter allows us to append missing data into the 
 * database record without modifying the object passed in by the user
*/
static bool db_write_next_v2_record(PwsDb *pdb, const PwsDbField* fields, const PwsDbField *extras, int *rc)
{
    assert(pdb);
    assert(fields);

    const PwsDbField *field = fields;
    bool has_title = false;
    while (field && field->type != FT_END)
    {
        if (field->type == FT_TITLE && field->value && strlen(field->value) > 0)
        {
            has_title = true;
        }
        field = field->next;
    }
    if (!has_title)
    {
        set_rc(rc, PRC_ERR_INVALID_ARG);
        return false;
    }

    field = fields;
    while (field)
    {
        if (field->type == FT_END)
        {
            if (field->next != NULL)
            {
                set_rc(rc, PRC_ERR_INVALID_ARG);
                return false;
            }
            break;
        }
        if (!db_write_next_field(pdb, field, rc))
            return false;
        field = field->next;
    }
    field = extras;
    while (field)
    {
        if (!db_write_next_field(pdb, field, rc))
            return false;
        field = field->next;
    }
    if (!db_write_next_field(pdb, &DB_FIELD_END, rc))
        return false;

    set_rc(rc, PRC_SUCCESS);
    return true;
}

static bool db_read_next_record(PwsDb *pdb, PwsDbRecord** record, int *rc)
{
    PwsDbField *fields = NULL;
    bool status = false;

    if (pdb->db_vers == PWSAFE_DB_V2)
    {
        status = db_read_next_v2_record(pdb, &fields, rc);
    }
    else
    {
        status = db_read_next_v1_record(pdb, &fields, rc);
    }
    if (status)
    {
        *record = alloc_record();
        PwsDbRecord *prec = *record;
        if (!prec)
        {
            set_rc(rc, PRC_ERR_ALLOC);
            free_fields(fields);
            return false;
        }
        prec->fields = fields;
    }
    else
    {
        // Partially-read fields are not returned to the caller
        free_fields(fields);
        if (rc && *rc == PRC_ERR_EOF)
        {
            // EOF on first block is not an error
            set_rc(rc, PRC_SUCCESS);
        }
    }
    return status;
}

static bool db_write_next_record(PwsDb *pdb, const PwsDbRecord* record, PwsDbField *extras, int *rc)
{
    assert(pdb);
    assert(record);

    if (record->fields)
    {
        if (!db_write_next_v2_record(pdb, record->fields, extras, rc))
            return false;
    }

    return true;
}

static bool db_write_v2_ident_record(PwsDb *pdb, int *rc)
{
    return db_write_next_v1_record(pdb, PWSAFE_V2_NAME_MAGIC, PWSAFE_V2_PASSWORD_MAGIC, "", rc);
}

static void db_compute_key(PwsDb *pdb, const char *pw)
{
    Header *h = &pdb->db_header;
    memcpy(pdb->cbc, h->iv, sizeof(pdb->cbc));
    SHA_CTX ctx;
    SHA1_Init(&ctx);
    size_t pw_len = strlen(pw);
    SHA1_Update(&ctx, (const uint8_t *)pw, pw_len);
    SHA1_Update(&ctx, h->salt, sizeof(h->salt));
    uint8_t key[SHA1_DIGEST_SIZE];
    SHA1_Final(key, &ctx);
    BF_set_key(&pdb->bf_ctx, sizeof(key), key);
    memset_func(key, 0, sizeof(key));
    memset_func(&ctx, 0, sizeof(ctx));
}

/** Sanity checks */
static bool check_invalid_args(bool test, int *rc)
{
    if (!test)
    {
        set_rc(rc, PRC_ERR_INVALID_ARG);
        return false;
    }
    return true;
}

static bool check_invalid_uuid(PwsDbRecord *prec, int *rc)
{
    while (prec != NULL)
    {
        // Check every UUID field, not just the first: all of them are written
        for (const PwsDbField *field = prec->fields; field != NULL; field = field->next)
        {
            if (field->type != FT_UUID || field->value == NULL)
                continue;
            const char *value = field->value;
            size_t len = strlen(value);
            if (len != 32)
            {
                set_rc(rc, PRC_ERR_INVALID_ARG);
                return false;
            }
            for (size_t i = 0; i < len; ++i)
            {
                // isxdigit() requires a value representable as unsigned char
                if (!isxdigit((unsigned char)value[i]))
                {
                    set_rc(rc, PRC_ERR_INVALID_ARG);
                    return false;
                }
            }
        }
        prec = prec->next;
    }
    return true;
}

PWSAFE_EXTERN int pws_db_record_count(const PwsDbRecord *records)
{
    int count = 0;
    const PwsDbRecord *record = records;
    while (record && count < MAX_RECORD_COUNT)
    {
        ++count;
        record = record->next;
    }
    if (count == MAX_RECORD_COUNT) count = -1;
    return count;
}

PWSAFE_EXTERN PwsDbRecord *pws_new_record()
{
    return alloc_record();
}

PWSAFE_EXTERN PwsDbRecord *pws_add_record(PwsDbRecord *records)
{
    PwsDbRecord *prec = alloc_record();
    if (prec != NULL)
    {
        prec->next = records;
    }
    return prec;
}

PWSAFE_EXTERN PwsDbField *pws_add_field(PwsDbRecord *record, PwsFieldType field_type, const char *value)
{
    if (record == NULL || field_type >= FT_END || value == NULL)
    {
        return NULL;
    }

    PwsDbField *pfield = NULL;

    char *pval = strdup(value);
    if (pval != NULL)
    {
        pfield = alloc_field(field_type, pval);
        if (pfield != NULL)
        {
            pfield->next = record->fields;
            record->fields = pfield;
        }
        else
        {
            free(pval);
            pval = NULL;
        }
    }
    return pfield;
}

PWSAFE_EXTERN void pws_free_db_records(PwsDbRecord *records)
{
    while (records != NULL)
    {
        // IMB 2023-06-18 It would be possible to double-free if somehow
        //   linked list becomes circular but at least loop won't be infinite
        PwsDbRecord *pnext = records->next;
        records->next = NULL;
        free_record(records);
        records = pnext;
    }
}

/**
 * Check if `password` unlocks the account database at `pathname`
 * \param [in] pathname The pathname of the account database
 * \param [in] password The database password
 * \param[out] rc Optional result code, set if operation fails.
 * \returns `true` if password is correct, `false` otherwise.
 */
PWSAFE_EXTERN int pws_db_check_password(const char *pathname, const char *password, int *rc)
{
    if (!check_invalid_args(pathname && password, rc))
        return false;

    int local_rc = PRC_SUCCESS;
    eval_sys_byte_order();

    FILE *f = fopen(pathname, "rb");
    if (!f)
    {
        set_rc(rc, PRC_ERR_OPEN);
        return false;
    }

    Header header;

    bool status = db_read_header(f, &header, &local_rc)
        && db_check_password(&header, password, &local_rc);

    fclose(f);
    memset_func(&header, 0, sizeof(header));

    set_rc(rc, local_rc);
    return status;
}

bool db_read_accounts(PwsDb *pdb, PwsDbRecord **records, int *rc)
{
    int local_rc = PRC_SUCCESS;
    *records = NULL;

    PwsDbRecord *phead = NULL, *p = NULL;

    // Read the first record to check for the V2 magic
    bool status = db_read_next_record(pdb, &p, &local_rc);
    if (status)
    {
        const char *ptitle = rec_get_title(p);
        if (ptitle != NULL)
        {
            if (strcmp(PWSAFE_V2_NAME_MAGIC, ptitle) == 0)
            {
                // V2 database, free the record and read the next
                free_record(p);
                pdb->db_vers = PWSAFE_DB_V2;
                status = db_read_next_record(pdb, &p, &local_rc);
            }
            else
            {
                pdb->db_vers = PWSAFE_DB_V1;
            }
        }
    }

    while (status)
    {
        const char *ptitle = rec_get_title(p);
        if (ptitle == NULL)
        {
            // No title field == something is wrong
            set_rc(rc, PRC_ERR_CORRUPT_DB);
            free_record(p);
            pws_free_db_records(phead);
            return false;
        }

        p->next = phead;
        phead = p;

        status = db_read_next_record(pdb, &p, &local_rc);
    }

    set_rc(rc, local_rc);
    if (local_rc != PRC_SUCCESS)
    {
        // Don't return a partial list of records along with an error
        pws_free_db_records(phead);
        return false;
    }
    *records = phead;
    return true;
}

int pws_generate_uuid(char uuid[33])
{
    const size_t uuid_len = 32;
    if (!generate_random((unsigned char *)uuid, uuid_len/2))
    {
        // It is probably better to write the record
        // without an UUID than to fail.
        // set_rc(rc, PRC_ERR_INIT_RANDOM);
        // return false;
        return PRC_ERR_FAIL;
    }
    uuid_bin_to_hex((unsigned char *)uuid, uuid, uuid_len/2);
    uuid[uuid_len] = 0;
    return PRC_SUCCESS;
}

static bool db_ensure_record_has_uuid(PwsDbRecord *rec, PwsDbRecord *records, char uuid[33])
{
    if (rec_get_uuid(rec) == NULL)
    {
        bool is_unique = false;
        do
        {
            if (pws_generate_uuid(uuid) != PRC_SUCCESS)
            {
                // `uuid` was not filled in. It is better to write the
                // record without a UUID than to fail.
                return false;
            }
            PwsDbRecord *r = records;
            while (r != NULL)
            {
                if (r != rec)
                {
                    const char *other_uuid;
                    if ((other_uuid = rec_get_uuid(r)) != NULL && memcmp(uuid, other_uuid, 32) == 0)
                    {
                        break;
                    }
                }
                r = r->next;
            }
            if (r == NULL)
            {
                is_unique = true;
            }
        } while (!is_unique);

        return true;
    }
    return false;
}

bool db_open(const char *pathname, const char *password, struct PwsDb *pdb, int *rc)
{
    int local_rc = PRC_SUCCESS;

    FILE *f = fopen(pathname, "rb");
    if (!f)
    {
        set_rc(rc, PRC_ERR_OPEN);
        return false;
    }

    Header header;
    
    bool status = db_read_header(f, &header, &local_rc)
        && db_check_password(&header, password, &local_rc);
    if (!status)
    {
        fclose(f);
        goto done;
    }

    init_pdb(pdb);
    pdb->db_file = f;
    memcpy(&pdb->db_header, &header, sizeof(pdb->db_header));

    db_compute_key(pdb, password);

done:
    memset_func(&header, 0, sizeof(header));
    set_rc(rc, local_rc);
    return status;
}

PWSAFE_EXTERN int pws_db_read(const char *pathname, const char *password, PwsDbRecord **records, int *rc)
{
    if (!check_invalid_args(pathname && password && records, rc))
        return false;

    *records = NULL;
    eval_sys_byte_order();

    int local_rc = PRC_SUCCESS;
    bool status;

    PwsDb pdb;
    status = db_open(pathname, password, &pdb, &local_rc);
    if (status)
    {
        status = db_read_accounts(&pdb, records, &local_rc);

        fclose(pdb.db_file);
        pdb.db_file = NULL;
    }
    // Wipe key schedule, header, and CBC state
    memset_func(&pdb, 0, sizeof(pdb));

    set_rc(rc, local_rc);
    return status;
}

/**
 * Create and open a new temporary file in the same directory as `pathname`
 * \param[out] tmp_pathname Allocated pathname of the temporary file,
 *   pass to db_finish_temp_file()
 */
static FILE *db_create_temp_file(const char *pathname, char **tmp_pathname, int *rc)
{
    *tmp_pathname = NULL;

    // pathname + ".XXXXXXXXXXXXXXXX.tmp"
    const size_t len = strlen(pathname) + 1 + 16 + 4 + 1;
    char *tmp = malloc(len);
    if (!tmp)
    {
        set_rc(rc, PRC_ERR_ALLOC);
        return NULL;
    }

    for (int attempt = 0; attempt < 16; ++attempt)
    {
        uint8_t rnd[8];
        char hex[17];
        if (!generate_random(rnd, sizeof(rnd)))
        {
            free(tmp);
            set_rc(rc, PRC_ERR_INIT_RANDOM);
            return NULL;
        }
        uuid_bin_to_hex(rnd, hex, sizeof(rnd));
        hex[16] = 0;
        snprintf(tmp, len, "%s.%s.tmp", pathname, hex);

#ifdef _WIN32
        int fd = _open(tmp, _O_CREAT | _O_EXCL | _O_WRONLY | _O_BINARY, _S_IREAD | _S_IWRITE);
#else
        int fd = open(tmp, O_CREAT | O_EXCL | O_WRONLY, S_IRUSR | S_IWUSR);
#endif
        if (fd < 0)
        {
            if (errno == EEXIST)
                continue;
            break;
        }

#ifdef _WIN32
        FILE *f = _fdopen(fd, "wb");
#else
        // Keep the permissions of the database being replaced
        struct stat st;
        if (stat(pathname, &st) == 0)
            (void)fchmod(fd, st.st_mode & 07777);
        FILE *f = fdopen(fd, "wb");
#endif
        if (!f)
        {
#ifdef _WIN32
            _close(fd);
#else
            close(fd);
#endif
            remove(tmp);
            break;
        }

        *tmp_pathname = tmp;
        return f;
    }

    free(tmp);
    set_rc(rc, PRC_ERR_OPEN);
    return NULL;
}

/**
 * Close the temporary file `f`. If `ok`, flush it to disk and move it over
 * `pathname`; otherwise, or if any of that fails, delete it.
 * Frees `tmp_pathname`.
 * \returns `true` if `pathname` was replaced
 */
static bool db_finish_temp_file(FILE *f, char *tmp_pathname, const char *pathname, bool ok, int *rc)
{
    if (ok)
    {
        if (fflush(f) != 0)
            ok = false;
#ifdef _WIN32
        else if (_commit(_fileno(f)) != 0)
            ok = false;
#else
        else if (fsync(fileno(f)) != 0)
            ok = false;
#endif
        if (!ok)
            set_rc(rc, PRC_ERR_WRITE);
    }

    // Buffered write errors can surface only at close
    if (fclose(f) != 0 && ok)
    {
        set_rc(rc, PRC_ERR_WRITE);
        ok = false;
    }

    if (ok)
    {
#ifdef _WIN32
        ok = MoveFileExA(tmp_pathname, pathname,
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
#else
        ok = rename(tmp_pathname, pathname) == 0;
#endif
        if (!ok)
            set_rc(rc, PRC_ERR_WRITE);
    }

    if (!ok)
        remove(tmp_pathname);
    free(tmp_pathname);
    return ok;
}

PWSAFE_EXTERN int pws_db_write(const char *pathname,
    const char *password, PwsDbRecord *records, int *rc)
{
    if (!check_invalid_args(pathname && password, rc))
        return false;

    if (!check_invalid_uuid(records, rc))
        return false;

    int local_rc = PRC_SUCCESS;
    eval_sys_byte_order();

    // Write to a temporary file and replace `pathname` only once the
    // whole database has been written and flushed successfully, so a
    // failure part way through never destroys the existing database
    char *tmp_pathname = NULL;
    FILE *f = db_create_temp_file(pathname, &tmp_pathname, &local_rc);
    if (!f)
    {
        set_rc(rc, local_rc);
        return false;
    }

    bool status = false;
    PwsDb pdb;
    init_pdb(&pdb);
    pdb.db_vers = PWSAFE_DB_V2;
    pdb.db_file = f;

    if (!db_init_header(&pdb.db_header, password, &local_rc)
        || !db_write_header(&pdb, &local_rc))
    {
        goto done;
    }

    db_compute_key(&pdb, password);

    // No need to write if database is empty
    if (records != NULL)
    {
        if (!db_write_v2_ident_record(&pdb, &local_rc))
        {
            goto done;
        }
    }

    PwsDbRecord *rec = records;
    while (rec != NULL)
    {
        PwsDbField *extras = NULL;
        char uuid[33];
        uuid[32] = 0;
        PwsDbField uuid_field = {
            NULL,
            FT_UUID,
            uuid
        };

        if (db_ensure_record_has_uuid(rec, records, uuid))
        {
            extras = &uuid_field;
        }

        if (!db_write_next_record(&pdb, rec, extras, &local_rc))
        {
            goto done;
        }
        rec = rec->next;
    }

    status = true;

done:
    // Wipe key schedule, header, and CBC state on every path
    memset_func(&pdb, 0, sizeof(PwsDb));
    status = db_finish_temp_file(f, tmp_pathname, pathname, status, &local_rc);
    set_rc(rc, local_rc);
    return status;
}