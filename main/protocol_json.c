#include "protocol_json.h"
#include <string.h>

cJSON *keyvalet_protocol_parse(const char *json, size_t length)
{
    if(!json || !length || length>=2048 || memchr(json,0,length))return NULL;
    bool quoted=false;
    for(size_t i=0;i<length;i++) {
        unsigned char c=json[i];
        if(c=='"'){quoted=!quoted;continue;}
        if(quoted){if(c<32||c>126||c=='\\')return NULL;continue;}
        if(c>='0'&&c<='9') {
            size_t first=i;
            while(i+1<length&&json[i+1]>='0'&&json[i+1]<='9')i++;
            if(json[first]=='0'&&i!=first)return NULL;
        } else if(!strchr("{}:, \r\n\t",c))return NULL;
    }
    if(quoted)return NULL;
    /* Callers supply an exact byte span, not necessarily a terminated string. */
    char text[2048];memcpy(text,json,length);text[length]=0;
    cJSON *root=cJSON_ParseWithLengthOpts(text,length+1,NULL,true);
    if(!cJSON_IsObject(root)){cJSON_Delete(root);return NULL;}
    for(cJSON *a=root->child;a;a=a->next){
        if(!cJSON_IsString(a)&&!cJSON_IsNumber(a)){cJSON_Delete(root);return NULL;}
        for(cJSON *b=a->next;b;b=b->next)if(!strcmp(a->string,b->string)){cJSON_Delete(root);return NULL;}
    }
    return root;
}
bool keyvalet_protocol_fields(const cJSON *root,const char *const *fields,size_t count)
{
    if(!cJSON_IsObject(root)||(size_t)cJSON_GetArraySize(root)!=count)return false;
    for(size_t i=0;i<count;i++)if(!cJSON_GetObjectItemCaseSensitive(root,fields[i]))return false;
    return true;
}
const char *keyvalet_protocol_string(const cJSON *root,const char *name)
{
    const cJSON *v=cJSON_GetObjectItemCaseSensitive(root,name);return cJSON_IsString(v)?v->valuestring:NULL;
}
bool keyvalet_protocol_hex(const char *text,size_t bytes)
{
    if(!text||strlen(text)!=bytes*2)return false;
    for(size_t i=0;i<bytes*2;i++)if(!((text[i]>='0'&&text[i]<='9')||(text[i]>='a'&&text[i]<='f')))return false;
    return true;
}
bool keyvalet_protocol_u64(const char *text,uint64_t *number)
{
    if(!text||!*text||(text[0]=='0'&&text[1]))return false;
    uint64_t n=0;
    for(const char *p=text;*p;p++){
        if(*p<'0'||*p>'9'||n>(UINT64_MAX-(unsigned)(*p-'0'))/10)return false;
        n=n*10+(unsigned)(*p-'0');
    }
    *number=n;return true;
}
bool keyvalet_protocol_number(const cJSON *root,const char *name,int64_t *number)
{
    const cJSON *v=cJSON_GetObjectItemCaseSensitive(root,name);
    if(!cJSON_IsNumber(v)||v->valuedouble<0||v->valuedouble>4102444800.0)return false;
    int64_t n=(int64_t)v->valuedouble;
    if(v->valuedouble!=(double)n)return false;
    *number=n;return true;
}
